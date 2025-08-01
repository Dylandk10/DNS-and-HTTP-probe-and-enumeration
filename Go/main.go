package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"
)

var commonSubdomains = []string{
	"www", "mail", "ftp", "api", "dev", "test", "m", "blog", "webmail",
	"smtp", "portal", "secure", "vpn", "shop",
}

var securityHeaders = map[string]string{
	"Strict-Transport-Security": "Helps enforce HTTPS connections.",
	"Content-Security-Policy":   "Prevents XSS by controlling allowed sources.",
	"X-Content-Type-Options":    "Prevents MIME-sniffing attacks.",
	"X-Frame-Options":           "Prevents clickjacking attacks.",
	"Referrer-Policy":           "Controls how much referrer info is shared.",
	"Permissions-Policy":        "Restricts browser features like camera, mic, etc.",
}

type TLSInfo struct {
	Version        string `json:"tls_version"`
	CipherSuite    string `json:"cipher_suite"`
	CertExpiryDate string `json:"cert_expiry_date"`
	DaysLeft       int    `json:"cert_days_left"`
}

type ProbeResult struct {
	StatusCode int    `json:"status_code"`
	FinalURL   string `json:"final_url"`
	Reachable  bool   `json:"reachable"`
}

type SubdomainResult struct {
	Subdomain string      `json:"subdomain"`
	IPs       []string    `json:"ips"`
	Probe     ProbeResult `json:"probe"`
}

type ScanResult struct {
	URL            string            `json:"url"`
	Headers        map[string]string `json:"headers"`
	MissingHeaders []string          `json:"missing_headers"`
	HTTPS          bool              `json:"https"`
	TLS            *TLSInfo          `json:"tls,omitempty"`
	Subdomains     []SubdomainResult `json:"subdomains_found"`
}


func fetchTLSInfo(host string) (*TLSInfo, error) {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", host+":443", &tls.Config{
		InsecureSkipVerify: true,
	})
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	state := conn.ConnectionState()
	cert := state.PeerCertificates[0]

	expiry := cert.NotAfter
	daysLeft := int(time.Until(expiry).Hours() / 24)

	return &TLSInfo{
		Version:        tlsVersionName(state.Version),
		CipherSuite:    tls.CipherSuiteName(state.CipherSuite),
		CertExpiryDate: expiry.Format(time.RFC3339),
		DaysLeft:       daysLeft,
	}, nil
}

func tlsVersionName(version uint16) string {
	switch version {
	case tls.VersionSSL30:
		return "SSL 3.0"
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return "Unknown"
	}
}

func probeSubdomain(ctx context.Context, scheme, fqdn string) ProbeResult {
	urlStr := fmt.Sprintf("%s://%s", scheme, fqdn)
	req, err := http.NewRequestWithContext(ctx, "GET", urlStr, nil)
	if err != nil {
		return ProbeResult{Reachable: false}
	}
	client := http.Client{
		Timeout: 5 * time.Second,
	}
	resp, err := client.Do(req)
	if err != nil {
		return ProbeResult{Reachable: false}
	}
	defer resp.Body.Close()

	return ProbeResult{
		StatusCode: resp.StatusCode,
		FinalURL:   resp.Request.URL.String(),
		Reachable:  true,
	}
}

func main() {

	//set up the required flags
	urlFlag := flag.String("url", "", "URL to scan (e.g. https://example.com)")
	outputFlag := flag.String("output", "", "Output file (JSON)")
	flag.Parse()

	if *urlFlag == "" {
		fmt.Println("Please specify --url e.g. https://example.com")
		os.Exit(1)
	}

	if *outputFlag == "" {
		fmt.Println("Please specify --output e.g. report.json")
		os.Exit(1)
	}

	parsedURL, err := url.Parse(*urlFlag)
	if err != nil {
		fmt.Printf("Invalid URL: %v\n", err)
		os.Exit(1)
	}

	//not lets get the host scanning

	scheme := parsedURL.Scheme
	host := parsedURL.Hostname()

	result := ScanResult{
		URL:            *urlFlag,
		Headers:        make(map[string]string),
		MissingHeaders: []string{},
		HTTPS:          scheme == "https",
		Subdomains:     []SubdomainResult{},
	}

	// ✅ Fetch headers for main URL
	client := http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(*urlFlag)
	if err != nil {
		fmt.Printf("Request error: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	for header := range securityHeaders {
		if val := resp.Header.Get(header); val != "" {
			result.Headers[header] = val
		} else {
			result.MissingHeaders = append(result.MissingHeaders, header)
		}
	}

	// ✅ TLS info (not parallel — only one domain)
	if result.HTTPS {
		tlsInfo, err := fetchTLSInfo(host)
		if err == nil {
			result.TLS = tlsInfo
		}
	}

	// ✅ Subdomain enumeration + probing (parallelized)
	ctx := context.Background()
	var wg sync.WaitGroup
	resultsChan := make(chan SubdomainResult, len(commonSubdomains)) // buffer avoids blocking

	for _, subdomain := range commonSubdomains {
		wg.Add(1)

		go func(sub string) {
			defer wg.Done()
			fqdn := sub + "." + host
			ips, err := net.LookupHost(fqdn)
			if err != nil {
				// no DNS record — skip
				return
			}
			probeRes := probeSubdomain(ctx, scheme, fqdn)
			resultsChan <- SubdomainResult{
				Subdomain: fqdn,
				IPs:       ips,
				Probe:     probeRes,
			}
		}(subdomain)
	}

	// ✅ Wait for all goroutines to finish, then close channel
	wg.Wait()
	close(resultsChan)

	// ✅ Gather results from channel
	for res := range resultsChan {
		result.Subdomains = append(result.Subdomains, res)
	}

	// ✅ Output JSON
	outJSON, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		fmt.Printf("JSON marshal error: %v\n", err)
		os.Exit(1)
	}

	if *outputFlag != "" {
		err = os.WriteFile(*outputFlag, outJSON, 0644)
		if err != nil {
			fmt.Printf("Write file error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Report saved to %s\n", *outputFlag)
	} else {
		fmt.Println(string(outJSON))
	}
}
