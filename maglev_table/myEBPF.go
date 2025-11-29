package main

import (
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"

	"github.com/cilium/cilium/pkg/byteorder"
	cmtypes "github.com/cilium/cilium/pkg/clustermesh/types"
	"github.com/cilium/cilium/pkg/loadbalancer"
	"github.com/cilium/cilium/pkg/loadbalancer/maps"
	"github.com/cilium/cilium/pkg/maglev"
	"github.com/cilium/ebpf"
	"github.com/cilium/hive/cell"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

const (
	MaglevTableSize = 16381
)

func getCiliumServiceID(client *kubernetes.Clientset, svcName, namespace string) (loadbalancer.ServiceID, error) {

	// Fetch K8s service
	svc, err := client.CoreV1().Services(namespace).Get(context.Background(), svcName, metav1.GetOptions{})
	if err != nil {
		return 0, fmt.Errorf("failed to get service: %w", err)
	}

	if svc.Spec.ClusterIP == "" || svc.Spec.ClusterIP == "None" {
		return 0, fmt.Errorf("service has no ClusterIP")
	}

	clusterIP := net.ParseIP(svc.Spec.ClusterIP).To4()
	if clusterIP == nil {
		return 0, fmt.Errorf("invalid ClusterIP %s", svc.Spec.ClusterIP)
	}

	targetPort := uint16(svc.Spec.Ports[0].Port)
	fmt.Println("ClusterIP: ", clusterIP, " TargetPort: ", targetPort)

	// Open reverse NAT map
	svcMap, err := ebpf.LoadPinnedMap("/sys/fs/bpf/tc/globals/cilium_lb4_reverse_nat", nil)
	if err != nil {
		return 0, fmt.Errorf("failed to open reverse NAT map: %w", err)
	}

	var rawkey [2]byte
	var rawval [6]byte

	iter := svcMap.Iterate()
	for iter.Next(&rawkey, &rawval) {

		key := binary.BigEndian.Uint16(rawkey[:2])      // ServiceID
		rawAddr := binary.BigEndian.Uint32(rawval[0:4]) // ClusterIP
		ip := net.IPv4(
			byte(rawAddr>>24),
			byte(rawAddr>>16),
			byte(rawAddr>>8),
			byte(rawAddr),
		)

		port := binary.BigEndian.Uint16(rawval[4:6]) // Port Number
		fmt.Println("ServiceID(key): ", key, " IP: ", ip.String(), " Port: ", port)

		// Check for match
		if ip.Equal(clusterIP) && port == targetPort {
			return loadbalancer.ServiceID(key), nil
		}
	}

	if err := iter.Err(); err != nil {
		return 0, fmt.Errorf("iteration error: %w", err)
	}

	return 0, fmt.Errorf("service %s not found in cilium_lb4_reverse_nat", svcName)
}

func getKubeClient() *kubernetes.Clientset {
	// Running on cluster node, not inside a pod
	configPath := "/etc/kubernetes/kubelet.conf"

	config, err := clientcmd.BuildConfigFromFlags("", configPath)
	if err != nil {
		panic(err)
	}

	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		panic(err)
	}

	return clientset
}

type Backend struct {
	Address     uint32
	Port        uint16
	Proto       uint8
	Flags       uint8
	RevNatIndex uint32
}

func main() {

	serviceName := flag.String("service", "", "Service name")

	flag.Parse()

	if *serviceName == "" {
		fmt.Println("Usage: ./<exec> -service <name>")
		return
	}

	client := getKubeClient()

	svcId, err := getCiliumServiceID(client, *serviceName, "default")
	if err != nil {
		panic(err)
	}
	fmt.Println("svcId: ", svcId)

	// Get service
	svc, err := client.CoreV1().Services("default").Get(context.Background(), *serviceName, metav1.GetOptions{})
	if err != nil {
		panic(err)
	}

	// Convert selector map -> string
	selector := metav1.FormatLabelSelector(&metav1.LabelSelector{MatchLabels: svc.Spec.Selector})

	nodeName, _ := os.Hostname()

	podList, err := client.CoreV1().Pods("default").List(context.Background(), metav1.ListOptions{
		LabelSelector: selector,
		FieldSelector: "spec.nodeName=" + nodeName,
	})

	if err != nil {
		panic(err)
	}

	if len(podList.Items) == 0 {
		fmt.Println("No pods found for service:", *serviceName)
	}

	// Storing backend IP of all pods of a service running on a node.
	podIPs := map[string]bool{}

	for _, p := range podList.Items {
		ip := p.Status.PodIP
		fmt.Println("Pod Ip:", ip)
		podIPs[ip] = true
	}

	// Opening cilium_lb4_backends_v3 map
	m, err := ebpf.LoadPinnedMap("/sys/fs/bpf/tc/globals/cilium_lb4_backends_v3", nil)
	if err != nil {
		panic(err)
	}

	fmt.Println("Opened cilium_lb4_backends_v3 map Successfully", m)

	var key loadbalancer.BackendID
	var val Backend

	// Convert BPF map → slice of BackendInfo
	var backendList []maglev.BackendInfo

	iter := m.Iterate()
	for iter.Next(&key, &val) {
		// Convert BE uint32 -> IPv4
		ip := make(net.IP, 4)
		binary.LittleEndian.PutUint32(ip, val.Address)
		ipStr := ip.String()

		// Filter based on pod IPs you collected
		if !podIPs[ipStr] {
			continue // skip this backend
		}

		// Convert net.IP → AddrCluster
		clusterAddr, ok := cmtypes.AddrClusterFromIP(ip)
		if !ok {
			panic("invalid IP")
		}

		addr := loadbalancer.NewL3n4Addr(
			loadbalancer.L4Type(val.Proto),
			clusterAddr,
			val.Port,
			0,
		)

		backendList = append(backendList, maglev.BackendInfo{
			ID:     loadbalancer.BackendID(key),
			Addr:   addr,
			Weight: 1,
		})

	}

	if err := iter.Err(); err != nil {
		panic(err)
	}

	// Build the iterator expected by GetLookupTable
	backendSeq := func(yield func(maglev.BackendInfo) bool) {
		for _, b := range backendList {
			if !yield(b) {
				return
			}
		}
	}

	lc := cell.NewDefaultLifecycle(nil, 0, 0)
	maglevCfg, err := maglev.UserConfig{
		TableSize: MaglevTableSize,
		HashSeed:  maglev.DefaultHashSeed,
	}.ToConfig()

	if err != nil {
		panic(err)
	}

	ml := maglev.New(maglevCfg, lc)

	// Compute Maglev table
	lc.Start(slog.Default(), context.Background())
	lookupTable := ml.GetLookupTable(backendSeq)
	lc.Stop(slog.Default(), context.Background())

	fmt.Println("Maglev table length:", len(lookupTable))
	fmt.Println("First 20 entries:", lookupTable[:20])

	outerMap, _ := ebpf.LoadPinnedMap("/sys/fs/bpf/tc/globals/cilium_lb4_maglev", nil)

	fmt.Println("Opened cilium_lb4_maglev map Successfully", outerMap)

	maglevInnerMapSpec := maps.NewMaglevInnerMapSpec(MaglevTableSize)
	inner, err := ebpf.NewMap(maglevInnerMapSpec)

	if err != nil {
		panic(err)
	}

	defer inner.Close()

	var singletonKey maps.MaglevInnerKey
	if err := inner.Update(singletonKey, lookupTable, 0); err != nil {
		panic(err)
	}

	fmt.Println("Main Inner Map hun: ", inner)

	outerKey := &maps.MaglevOuterKey{
		RevNatID: byteorder.HostToNetwork16(uint16(55)),
	}
	outerValue := &maps.MaglevOuterVal{FD: uint32(inner.FD())}
	err = outerMap.Update(outerKey, outerValue, ebpf.UpdateAny)
	if err != nil {
		panic(err)
	}

	fmt.Println("Finally Update Ho Gaya")

}
