package blockcheck

import (
	"compress/gzip"
	"context"
	"crypto/x509"
	"encoding/json"
	"html"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/MalenkiySolovey/solovey-host/componenthost/health"
)

const (
	youtubeMediaTarget     = "redirector.googlevideo.com"
	youtubeDiscoveryBudget = 8 * time.Second
	youtubeWatchBytes      = 2_000_000
	youtubeMappingBytes    = 2048
	youtubeWatchUserAgent  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36"
)

func probeBudget(probe Probe) time.Duration {
	if probe == YouTubeCDN {
		return youtubeDiscoveryBudget + ProbeBudget
	}
	return ProbeBudget
}

type youtubeNode struct {
	host, source string
	// Retain the signed query only within this probe, never in a result.
	sample *url.URL
}

func probeYouTubeCDN(ctx context.Context, row *Result, path Path, family Family, permit func(netip.Addr) bool, roots *x509.CertPool) {
	row.Stage = StageDiscovery
	if path.Resolve == nil {
		row.Status, row.Reason = Unsupported, string(ErrResolverUnsupported)
		return
	}
	if path.DialTCP == nil && path.DialNamedStream == nil {
		row.Status, row.Reason = Unsupported, string(ErrNoProbeCapability)
		return
	}
	// All requests use the selected provider. A PANEL ingress may route the
	// watch page and the discovered node to different egresses.
	discovery, cancel := context.WithTimeout(ctx, youtubeDiscoveryBudget)
	node, pathErr := discoverYouTubeNode(discovery, path, family, permit, roots)
	cancel()
	if pathErr != nil {
		row.Status, row.Reason = Unobservable, pathReason(pathErr)
		return
	}
	if node.host == "" {
		row.Status, row.Reason = Unobservable, "youtube_cdn_not_discovered"
		return
	}
	if err := path.Current(ctx); err != nil {
		row.Status, row.Reason = Unobservable, pathReason(err)
		return
	}
	endpointCtx, done := context.WithTimeout(ctx, ProbeBudget)
	defer done()
	observed := Result{Cell: Cell{Target: row.Target, Probe: TLS}, TargetRef: row.TargetRef}
	exchange := httpProbeRequest{roots: roots}
	if node.sample != nil {
		observed.Probe = HTTPSData
		exchange.request = newProbeRequest(http.MethodGet, node.host, node.sample)
		exchange.request.Header.Set("Accept-Encoding", "identity")
		exchange.body = receiveYouTubeSample
	}
	performEndpointProbe(endpointCtx, &observed, Target{Host: node.host}, path, family, permit, exchange)
	if endpointCtx.Err() == context.DeadlineExceeded && observed.Reason != string(ErrGenerationChanged) {
		observed.Status, observed.Reason = Timeout, ""
	}
	if node.sample == nil && observed.Status == OK {
		observed.Status, observed.Reason = Unobservable, "youtube_cdn_tls_only"
	}
	observed.Probe = YouTubeCDN
	observed.CDNHost, observed.CDNRef, observed.CDNSource = node.host, health.Revision(node.host), node.source
	*row = observed
}

func discoverYouTubeNode(ctx context.Context, path Path, family Family, permit func(netip.Addr) bool, roots *x509.CertPool) (youtubeNode, error) {
	for _, source := range [...]struct {
		host, resource, query, label string
		probe                        Probe
		budget                       time.Duration
		limit                        int64
	}{
		{"www.youtube.com", "/watch", "v=dQw4w9WgXcQ&hl=en", "player", HTTPS, 3 * time.Second, youtubeWatchBytes},
		{"redirector.gvt1.com", "/report_mapping", "di=no", "mapping_https", HTTPS, 2 * time.Second, youtubeMappingBytes},
		{youtubeMediaTarget, "/report_mapping", "di=no", "mapping_http", HTTP, 2 * time.Second, youtubeMappingBytes},
	} {
		if ctx.Err() != nil {
			return youtubeNode{}, nil
		}
		attempt, cancel := context.WithTimeout(ctx, source.budget)
		if err := path.Current(attempt); err != nil {
			cancel()
			return youtubeNode{}, err
		}
		request := newProbeRequest(http.MethodGet, source.host, &url.URL{Path: source.resource, RawQuery: source.query})
		request.Header.Set("Accept-Encoding", "identity")
		if source.label == "player" {
			request.Header.Set("User-Agent", youtubeWatchUserAgent)
			request.Header.Set("Accept", "text/html,application/xhtml+xml")
			request.Header.Set("Accept-Language", "en-US,en;q=0.8")
		}
		var body []byte
		exchange := httpProbeRequest{request: request, roots: roots, body: func(_ *Result, response *http.Response, raw *io.LimitedReader) {
			body = readYouTubeDiscovery(response, raw, source.limit)
		}}
		observed := Result{Cell: Cell{Probe: source.probe}}
		performEndpointProbe(attempt, &observed, Target{Host: source.host}, path, family, permit, exchange)
		cancel()
		if observed.Reason == string(ErrGenerationChanged) {
			return youtubeNode{}, ErrGenerationChanged
		}
		if ctx.Err() != nil || observed.Status != HTTPResponse || observed.HTTPStatus != http.StatusOK || source.probe == HTTPS && !observed.TLSVerified {
			continue
		}
		var node youtubeNode
		if source.label == "player" {
			node = parseYouTubePlayer(string(body))
		} else {
			node.host = googleVideoMapping(string(body))
		}
		if node.host != "" {
			node.source = source.label
			return node, nil
		}
	}
	return youtubeNode{}, nil
}

func receiveYouTubeSample(row *Result, response *http.Response, raw *io.LimitedReader) {
	mediaType, _, _ := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if mediaType == "text/html" || mediaType == "application/xhtml+xml" {
		row.Status, row.Reason = Unobservable, "youtube_cdn_non_media_response"
		return
	}
	receiveTransferSample(row, response, raw)
}

func readYouTubeDiscovery(response *http.Response, raw *io.LimitedReader, limit int64) []byte {
	// Bound both the HTTP wire (including framing) and any decompressed body.
	raw.N = limit + maxTransferFramingBytes
	var reader io.Reader = response.Body
	switch strings.ToLower(response.Header.Get("Content-Encoding")) {
	case "", "identity":
	case "gzip":
		decoded, err := gzip.NewReader(reader)
		if err != nil {
			return nil
		}
		defer decoded.Close()
		reader = decoded
	default:
		return nil
	}
	payload, _ := io.ReadAll(io.LimitReader(reader, limit))
	return payload
}

var (
	googleVideoNode = regexp.MustCompile(`^r{1,2}[0-9]+(?:---|\.)sn-[a-z0-9][a-z0-9-]*\.googlevideo\.com$`)
	playerProbeURL  = regexp.MustCompile(`"probeUrl"\s*:\s*("(?:[^"\\]|\\.)*")`)
	playerStreamURL = regexp.MustCompile(`"serverAbrStreamingUrl"\s*:\s*("(?:[^"\\]|\\.)*")`)
)

func googleVideoHost(host string) string {
	host = strings.ToLower(host)
	if validHost(host) && googleVideoNode.MatchString(host) {
		return host
	}
	return ""
}

func playerResource(literal string) (string, *url.URL) {
	var value string
	if len(literal) > 4096 || json.Unmarshal([]byte(literal), &value) != nil {
		return "", nil
	}
	resource, err := url.Parse(html.UnescapeString(value))
	if err != nil || resource.Scheme != "https" || resource.User != nil || resource.Fragment != "" ||
		resource.Port() != "" && resource.Port() != "443" {
		return "", nil
	}
	return googleVideoHost(resource.Hostname()), resource
}

func parseYouTubePlayer(page string) youtubeNode {
	for _, match := range playerProbeURL.FindAllStringSubmatch(page, 8) {
		if host, resource := playerResource(match[1]); host != "" && resource.EscapedPath() == "/videogoodput" && resource.RawQuery != "" {
			return youtubeNode{host: host, sample: &url.URL{Path: resource.Path, RawQuery: resource.RawQuery}}
		}
	}
	for _, match := range playerStreamURL.FindAllStringSubmatch(page, 8) {
		if host, _ := playerResource(match[1]); host != "" {
			return youtubeNode{host: host}
		}
	}
	return youtubeNode{}
}

func googleVideoMapping(body string) string {
	// The address before the arrow is irrelevant to the probe. Only consume
	// the mapping cluster; resolve the derived hostname via the selected path.
	const clusterFrom = "uzpkfa50vqlgb61wrmhc72xsnid83ytoje94-"
	const clusterTo = "0123456789abcdefghijklmnopqrstuvwxyz-"
	for line := range strings.Lines(body) {
		address, cluster, ok := strings.Cut(line, "=>")
		if !ok {
			continue
		}
		if _, err := netip.ParseAddr(strings.TrimSpace(address)); err != nil {
			continue
		}
		cluster = strings.ToLower(strings.TrimSpace(cluster))
		if cluster == "" || len(cluster) > 54 {
			continue
		}
		translated := make([]byte, len(cluster))
		for i := range translated {
			index := strings.IndexByte(clusterFrom, cluster[i])
			if index < 0 {
				return ""
			}
			translated[i] = clusterTo[index]
		}
		return googleVideoHost("rr1---sn-" + string(translated) + ".googlevideo.com")
	}
	return ""
}
