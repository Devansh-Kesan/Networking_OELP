package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

type PodStats struct {
	CPUUsageUsec uint64
	MemoryBytes  uint64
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

// read a numeric value from single-value files
func readUintFromFile(path string) uint64 {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	r := bufio.NewScanner(f)
	if r.Scan() {
		parts := strings.Fields(r.Text())
		n, _ := strconv.ParseUint(parts[len(parts)-1], 10, 64)
		return n
	}
	return 0
}

// parse cpu.stat and return usage_usec
func parseCPUStat(path string) uint64 {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "usage_usec ") {
			v := strings.Split(line, " ")
			val, _ := strconv.ParseUint(v[1], 10, 64)
			return val
		}
	}
	return 0
}

func uidToCgroupPath(uid string) string {
	uid = strings.ReplaceAll(uid, "-", "_")
	candidates := []string{
		filepath.Join("/sys/fs/cgroup/kubepods.slice", "kubepods-pod"+uid+".slice"),                                      // Guaranteed
		filepath.Join("/sys/fs/cgroup/kubepods.slice/kubepods-burstable.slice", "kubepods-burstable-pod"+uid+".slice"),   // Burstable
		filepath.Join("/sys/fs/cgroup/kubepods.slice/kubepods-besteffort.slice", "kubepods-besteffort-pod"+uid+".slice"), // BestEffort
	}

	for _, path := range candidates {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}

	return "" // Not found — very important to detect failure
}

func collectForPodUID(uid string) PodStats {
	base := uidToCgroupPath(uid)
	cpu := parseCPUStat(filepath.Join(base, "cpu.stat"))
	mem := readUintFromFile(filepath.Join(base, "memory.current"))
	return PodStats{CPUUsageUsec: cpu, MemoryBytes: mem}
}

func main() {

	serviceName := flag.String("service", "", "Service name to monitor")
	namespace := flag.String("namespace", "default", "Namespace of the service")

	flag.Parse()

	if *serviceName == "" {
		fmt.Println("Usage: ./collector -service <name> -namespace <ns>")
		return
	}

	client := getKubeClient()

	// Get service
	svc, err := client.CoreV1().Services(*namespace).Get(context.Background(), *serviceName, metav1.GetOptions{})
	if err != nil {
		panic(err)
	}

	// Convert selector map → string
	selector := metav1.FormatLabelSelector(&metav1.LabelSelector{MatchLabels: svc.Spec.Selector})

	nodeName, _ := os.Hostname()

	podList, err := client.CoreV1().Pods(*namespace).List(context.Background(), metav1.ListOptions{
		LabelSelector: selector,
		FieldSelector: "spec.nodeName=" + nodeName,
	})
	if err != nil {
		panic(err)
	}

	if len(podList.Items) == 0 {
		fmt.Println("No pods found for service:", *serviceName)
		return
	}

	fmt.Println("Monitoring pods for service:", *serviceName)
	fmt.Println("Pods found:", len(podList.Items))

	prev := map[string]PodStats{}
	for _, p := range podList.Items {
		uid := string(p.UID)
		prev[uid] = collectForPodUID(uid)
	}

	time.Sleep(1 * time.Second)

	for {
		fmt.Println("=== Metrics Snapshot ===", time.Now().Format("15:04:05"))
		for _, p := range podList.Items {
			uid := string(p.UID)
			name := p.Name

			now := collectForPodUID(uid)
			prevVal := prev[uid]

			delta := now.CPUUsageUsec - prevVal.CPUUsageUsec
			millicores := (float64(delta) / 1_000_000.0) * 1000.0

			fmt.Printf("%-28s CPU=%6.1fm  MEM=%6.2f MiB\n",
				name,
				millicores,
				float64(now.MemoryBytes)/(1024*1024),
			)
			prev[uid] = now
		}
		fmt.Println()
		time.Sleep(1 * time.Second)
	}
}
