// ipscan checks rendered Kubernetes manifests for IP and CIDR values that the
// Kubernetes 1.38 API server rejects (KEP-4858, StrictIPCIDRValidation locked on).
//
// It calls the upstream validation functions from k8s.io/apimachinery with
// strictValidation=true (what a 1.38 API server does) and again with false
// (what an API server with the gate off did), so it can tell values that only
// the stricter rules reject from values that were never valid.
//
// Usage:
//
//	ipscan scan [-label name] file.yaml...   JSON lines, one per IP/CIDR value
//	ipscan knobs values.yaml                 JSON list of values paths to inject
//	ipscan yaml2json file.yaml               convert one YAML document to JSON
//	ipscan docs file.yaml                    JSON lines, one per YAML document
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"sigs.k8s.io/yaml"
)

type finding struct {
	Label    string   `json:"label,omitempty"`
	Kind     string   `json:"kind"`
	Name     string   `json:"name"`
	Path     string   `json:"path"`
	Field    string   `json:"field"`
	Scope    string   `json:"scope"`
	Value    string   `json:"value"`
	Verdict  string   `json:"verdict"`
	Errors   []string `json:"errors,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

type kindIP int

const (
	ipLegacy kindIP = iota
	cidrLegacy
	ipStrict   // canonical form required, always (IPv6 EndpointSlice addresses)
	cidrStrict // fields that were always strict (ServiceCIDR)
)

var out *json.Encoder

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: ipscan scan|knobs ...")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "scan":
		fs := flag.NewFlagSet("scan", flag.ExitOnError)
		label := fs.String("label", "", "label added to every finding (chart name)")
		_ = fs.Parse(os.Args[2:])
		w := bufio.NewWriter(os.Stdout)
		defer w.Flush()
		out = json.NewEncoder(w)
		for _, f := range fs.Args() {
			if err := scanFile(*label, f); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
		}
	case "knobs":
		if len(os.Args) != 3 {
			fmt.Fprintln(os.Stderr, "usage: ipscan knobs values.yaml")
			os.Exit(2)
		}
		if err := knobs(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "docs":
		if len(os.Args) != 3 {
			fmt.Fprintln(os.Stderr, "usage: ipscan docs file.yaml")
			os.Exit(2)
		}
		data, err := os.ReadFile(os.Args[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		docs, err := splitDocs(os.Args[2], data)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		w := bufio.NewWriter(os.Stdout)
		for _, doc := range docs {
			if strings.TrimSpace(doc) == "" {
				continue
			}
			j, err := yaml.YAMLToJSON([]byte(doc))
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			if string(j) != "null" {
				_, _ = w.Write(append(j, '\n'))
			}
		}
		_ = w.Flush()
	case "yaml2json":
		if len(os.Args) != 3 {
			fmt.Fprintln(os.Stderr, "usage: ipscan yaml2json file.yaml")
			os.Exit(2)
		}
		data, err := os.ReadFile(os.Args[2])
		if err == nil {
			data, err = yaml.YAMLToJSON(data)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		_, _ = os.Stdout.Write(append(data, '\n'))
	default:
		fmt.Fprintln(os.Stderr, "unknown command", os.Args[1])
		os.Exit(2)
	}
}

// A document separator may carry a trailing comment. Anything else after it
// (an inline document) is refused rather than silently skipped.
var (
	docSep      = regexp.MustCompile(`(?m)^---[ \t]*(#.*)?$`)
	docSepOther = regexp.MustCompile(`(?m)^---[ \t]*[^ \t#\n].*$`)
)

func splitDocs(path string, data []byte) ([]string, error) {
	if m := docSepOther.Find(data); m != nil {
		return nil, fmt.Errorf("%s: unsupported document separator %q", path, m)
	}
	return docSep.Split(string(data), -1), nil
}

func scanFile(label, path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	docs, err := splitDocs(path, data)
	if err != nil {
		return err
	}
	for i, doc := range docs {
		if strings.TrimSpace(doc) == "" {
			continue
		}
		var obj map[string]any
		if err := yaml.Unmarshal([]byte(doc), &obj); err != nil {
			return fmt.Errorf("%s doc %d: %w", path, i, err)
		}
		if obj == nil {
			continue
		}
		scanObject(label, obj)
	}
	return nil
}

func scanObject(label string, obj map[string]any) {
	kind, _ := obj["kind"].(string)
	if kind == "List" {
		for _, it := range list(obj["items"]) {
			if m, ok := it.(map[string]any); ok {
				scanObject(label, m)
			}
		}
		return
	}
	name := str(get(obj, "metadata", "name"))
	if ns := str(get(obj, "metadata", "namespace")); ns != "" {
		name = ns + "/" + name
	}
	emit := func(p, fld, scope, value string, k kindIP) {
		check(label, kind, name, p, fld, scope, value, k)
	}

	switch kind {
	case "Pod":
		podSpec(get(obj, "spec"), "spec", emit)
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job":
		podSpec(get(obj, "spec", "template", "spec"), "spec.template.spec", emit)
	case "CronJob":
		podSpec(get(obj, "spec", "jobTemplate", "spec", "template", "spec"), "spec.jobTemplate.spec.template.spec", emit)
	case "PodTemplate":
		podSpec(get(obj, "template", "spec"), "template.spec", emit)
	case "Service":
		service(obj, emit)
	case "NetworkPolicy":
		if strings.HasPrefix(str(obj["apiVersion"]), "networking.k8s.io/") {
			netpol(obj, emit)
		} else {
			nested(obj, "", emit)
		}
	case "Endpoints":
		for i, s := range list(get(obj, "subsets")) {
			for _, key := range []string{"addresses", "notReadyAddresses"} {
				for j, a := range list(get(s, key)) {
					if v, ok := get(a, "ip").(string); ok {
						emit(fmt.Sprintf("subsets[%d].%s[%d].ip", i, key, j), "endpoints.ip", "core", v, ipLegacy)
					}
				}
			}
		}
	case "EndpointSlice":
		// IPv4 slices use the legacy check; IPv6 slices also require canonical form.
		k := map[string]kindIP{"IPv4": ipLegacy, "IPv6": ipStrict}
		if kt, ok := k[str(obj["addressType"])]; ok {
			for i, e := range list(obj["endpoints"]) {
				for j, a := range list(get(e, "addresses")) {
					emit(fmt.Sprintf("endpoints[%d].addresses[%d]", i, j), "endpointslice.address", "core", str(a), kt)
				}
			}
		}
	case "Ingress":
		for i, in := range list(get(obj, "status", "loadBalancer", "ingress")) {
			if v, ok := get(in, "ip").(string); ok {
				emit(fmt.Sprintf("status.loadBalancer.ingress[%d].ip", i), "ingress.status.ip", "core", v, ipLegacy)
			}
		}
	case "ServiceCIDR":
		for i, c := range list(get(obj, "spec", "cidrs")) {
			emit(fmt.Sprintf("spec.cidrs[%d]", i), "servicecidr.cidr", "core", str(c), cidrStrict)
		}
	case "Node":
		if v, ok := get(obj, "spec", "podCIDR").(string); ok && v != "" {
			emit("spec.podCIDR", "node.podCIDR", "core", v, cidrLegacy)
		}
		for i, c := range list(get(obj, "spec", "podCIDRs")) {
			emit(fmt.Sprintf("spec.podCIDRs[%d]", i), "node.podCIDR", "core", str(c), cidrLegacy)
		}
	default:
		// Custom resources and anything else: the API server does not validate
		// these fields, but an operator may copy them into a Pod or Service.
		nested(obj, "", emit)
	}
}

type emitter func(path, fld, scope, value string, k kindIP)

func podSpec(spec any, base string, emit emitter) {
	for i, ns := range list(get(spec, "dnsConfig", "nameservers")) {
		emit(fmt.Sprintf("%s.dnsConfig.nameservers[%d]", base, i), "pod.dnsConfig.nameservers", "core", str(ns), ipLegacy)
	}
	for i, ha := range list(get(spec, "hostAliases")) {
		if v, ok := get(ha, "ip").(string); ok {
			emit(fmt.Sprintf("%s.hostAliases[%d].ip", base, i), "pod.hostAliases.ip", "core", v, ipLegacy)
		}
	}
}

const lbAnnotation = "service.beta.kubernetes.io/load-balancer-source-ranges"

func service(obj map[string]any, emit emitter) {
	if v, ok := get(obj, "spec", "clusterIP").(string); ok && v != "" && v != "None" {
		emit("spec.clusterIP", "service.clusterIP", "core", v, ipLegacy)
	}
	for i, c := range list(get(obj, "spec", "clusterIPs")) {
		if v := str(c); v != "" && v != "None" {
			emit(fmt.Sprintf("spec.clusterIPs[%d]", i), "service.clusterIP", "core", v, ipLegacy)
		}
	}
	for i, c := range list(get(obj, "spec", "externalIPs")) {
		emit(fmt.Sprintf("spec.externalIPs[%d]", i), "service.externalIPs", "core", str(c), ipLegacy)
	}
	ranges := list(get(obj, "spec", "loadBalancerSourceRanges"))
	for i, c := range ranges {
		// The API server trims whitespace around these values before validating.
		emit(fmt.Sprintf("spec.loadBalancerSourceRanges[%d]", i), "service.loadBalancerSourceRanges", "core", strings.TrimSpace(str(c)), cidrLegacy)
	}
	if len(ranges) == 0 {
		if v, ok := get(obj, "metadata", "annotations", lbAnnotation).(string); ok && strings.TrimSpace(v) != "" {
			for _, c := range strings.Split(strings.TrimSpace(v), ",") {
				emit("metadata.annotations["+lbAnnotation+"]", "service.loadBalancerSourceRanges", "core", strings.TrimSpace(c), cidrLegacy)
			}
		}
	}
	for i, in := range list(get(obj, "status", "loadBalancer", "ingress")) {
		if v, ok := get(in, "ip").(string); ok {
			emit(fmt.Sprintf("status.loadBalancer.ingress[%d].ip", i), "service.status.ip", "core", v, ipLegacy)
		}
	}
}

func netpol(obj map[string]any, emit emitter) {
	for _, dir := range [][2]string{{"ingress", "from"}, {"egress", "to"}} {
		for i, rule := range list(get(obj, "spec", dir[0])) {
			for j, peer := range list(get(rule, dir[1])) {
				ipb := get(peer, "ipBlock")
				if ipb == nil {
					continue
				}
				base := fmt.Sprintf("spec.%s[%d].%s[%d].ipBlock", dir[0], i, dir[1], j)
				if v, ok := get(ipb, "cidr").(string); ok {
					emit(base+".cidr", "networkpolicy.ipBlock", "core", v, cidrLegacy)
				}
				for k, e := range list(get(ipb, "except")) {
					emit(fmt.Sprintf("%s.except[%d]", base, k), "networkpolicy.ipBlock", "core", str(e), cidrLegacy)
				}
			}
		}
	}
}

// nested walks any object for the same field names. Matches here are not
// validated by the API server directly; they matter when a controller copies
// them into a Pod, Service or NetworkPolicy.
func nested(node any, p string, emit emitter) {
	switch n := node.(type) {
	case map[string]any:
		keys := make([]string, 0, len(n))
		for k := range n {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := n[k]
			cp := join(p, k)
			switch k {
			case "dnsConfig":
				for i, ns := range list(get(v, "nameservers")) {
					emit(fmt.Sprintf("%s.nameservers[%d]", cp, i), "pod.dnsConfig.nameservers", "custom-resource", str(ns), ipLegacy)
				}
			case "hostAliases":
				for i, ha := range list(v) {
					if ip, ok := get(ha, "ip").(string); ok {
						emit(fmt.Sprintf("%s[%d].ip", cp, i), "pod.hostAliases.ip", "custom-resource", ip, ipLegacy)
					}
				}
			case "loadBalancerSourceRanges":
				for i, c := range list(v) {
					emit(fmt.Sprintf("%s[%d]", cp, i), "service.loadBalancerSourceRanges", "custom-resource", strings.TrimSpace(str(c)), cidrLegacy)
				}
			case "externalIPs":
				for i, c := range list(v) {
					emit(fmt.Sprintf("%s[%d]", cp, i), "service.externalIPs", "custom-resource", str(c), ipLegacy)
				}
			case "ipBlock":
				if c, ok := get(v, "cidr").(string); ok {
					emit(cp+".cidr", "networkpolicy.ipBlock", "custom-resource", c, cidrLegacy)
				}
				for i, e := range list(get(v, "except")) {
					emit(fmt.Sprintf("%s.except[%d]", cp, i), "networkpolicy.ipBlock", "custom-resource", str(e), cidrLegacy)
				}
			default:
				nested(v, cp, emit)
			}
		}
	case []any:
		for i, v := range n {
			nested(v, fmt.Sprintf("%s[%d]", p, i), emit)
		}
	}
}

func check(label, kind, name, p, fld, scope, value string, k kindIP) {
	fp := field.NewPath(p)
	var strict, loose field.ErrorList
	var warns []string
	switch k {
	case ipLegacy:
		strict = validation.IsValidIPForLegacyField(fp, value, true, nil)
		loose = validation.IsValidIPForLegacyField(fp, value, false, nil)
		if len(loose) == 0 {
			warns = validation.GetWarningsForIP(fp, value)
		}
	case cidrLegacy:
		strict = validation.IsValidCIDRForLegacyField(fp, value, true, nil)
		loose = validation.IsValidCIDRForLegacyField(fp, value, false, nil)
		if len(loose) == 0 {
			warns = validation.GetWarningsForCIDR(fp, value)
		}
	case ipStrict:
		// IPv6 EndpointSlice addresses required canonical form before KEP-4858 too.
		strict = validation.IsValidIP(fp, value)
		loose = strict
	case cidrStrict:
		strict = validation.IsValidCIDR(fp, value)
		loose = strict
	}
	verdict := "ok"
	switch {
	case len(loose) > 0:
		verdict = "invalid-always"
	case len(strict) > 0:
		verdict = "rejected-strict"
	case len(warns) > 0:
		verdict = "ok-warning"
	}
	f := finding{Label: label, Kind: kind, Name: name, Path: p, Field: fld, Scope: scope, Value: value, Verdict: verdict, Warnings: warns}
	for _, e := range strict {
		f.Errors = append(f.Errors, e.Error())
	}
	if err := out.Encode(f); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

var knobKeys = map[string]bool{"dnsConfig": true, "hostAliases": true, "loadBalancerSourceRanges": true, "externalIPs": true}

type knob struct {
	Path        []string `json:"path"`
	Key         string   `json:"key"`
	SiblingType bool     `json:"siblingType"`
}

// knobs lists values.yaml keys that usually feed the affected fields, walking
// maps only (list items cannot be addressed by a values override).
func knobs(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		return err
	}
	var found []knob
	var walk func(m map[string]any, p []string)
	walk = func(m map[string]any, p []string) {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			cp := append(append([]string{}, p...), k)
			if knobKeys[k] {
				_, hasType := m["type"]
				found = append(found, knob{Path: cp, Key: k, SiblingType: hasType})
				continue
			}
			if sub, ok := m[k].(map[string]any); ok {
				walk(sub, cp)
			}
		}
	}
	walk(root, nil)
	if found == nil {
		found = []knob{}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(found); err != nil {
		return err
	}
	_, err = os.Stdout.Write(buf.Bytes())
	return err
}

func get(v any, path ...string) any {
	for _, k := range path {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[k]
	}
	return v
}

func list(v any) []any {
	l, _ := v.([]any)
	return l
}

func str(v any) string {
	switch s := v.(type) {
	case string:
		return s
	case nil:
		return ""
	default:
		return fmt.Sprint(s)
	}
}

func join(p, k string) string {
	if p == "" {
		return k
	}
	return p + "." + k
}
