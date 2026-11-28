package blockcheck

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

const fixtureVideoHost = "rr1---sn-h0jelne7.googlevideo.com"

func TestDeepYouTubeProbePlanLeavesSavedDefinitionsIntact(t *testing.T) {
	_, cat, req, _ := fixture(t, Outbound, HTTPS)
	cat.Groups[0].Targets[0].Host = youtubeMediaTarget
	req.CatalogRevision = cat.Revision()
	plan, progress, quickBudget, err := prepareSuite(cat, SuiteRequest{RunRequest: req, Depth: Quick})
	if err != nil || len(plan) != 1 || len(plan[0].cells) != 1 || progress.TotalProbes != 1 || plan[0].cells[0].Probe != HTTPS {
		t.Fatalf("quick mode changed: %v %v %v", plan, progress, err)
	}
	plan, progress, budget, err := prepareSuite(cat, SuiteRequest{RunRequest: req, Depth: Deep})
	if err != nil || len(plan) != 1 || len(plan[0].cells) != 6 || plan[0].cells[5].Probe != YouTubeCDN || progress.TotalProbes != 6 ||
		budget-quickBudget != 4*3*ProbeBudget+2*ProbeBudget+probeBudget(YouTubeCDN) || req.CatalogRevision != cat.Revision() {
		t.Fatalf("deep probe not independently planned: %v %v (%v)", plan, progress, err)
	}
	if (Target{Name: "Video", Host: youtubeMediaTarget, Probes: []Probe{YouTubeCDN}}).validate() != nil ||
		(Target{Name: "Other site", Host: "fixture.example", Probes: []Probe{YouTubeCDN}}).validate() == nil {
		t.Fatal("explicit media probe must name the fixed YouTube media target")
	}
}

func TestYouTubeResourceAcceptsOnlyOfficialHTTPSMediaNodeAndSample(t *testing.T) {
	const safe = `"probeUrl":"https:\/\/` + fixtureVideoHost + `/videogoodput?id=fixture\u0026signature=SAMPLE"`
	node := parseYouTubePlayer(safe)
	if node.host != fixtureVideoHost || node.sample == nil || node.sample.RequestURI() != "/videogoodput?id=fixture&signature=SAMPLE" {
		t.Fatalf("signed sample not recognized: %+v", node)
	}
	for _, resource := range []string{
		"http://" + fixtureVideoHost + "/videogoodput?a=1",
		"https://" + fixtureVideoHost + ".invalid/videogoodput?a=1",
		"https://" + fixtureVideoHost + "@127.0.0.1/videogoodput?a=1",
		"https://ignored@" + fixtureVideoHost + "/videogoodput?a=1",
		"https://" + fixtureVideoHost + ":81/videogoodput?a=1",
		"https://" + fixtureVideoHost + "/alternate?a=1",
		"https://" + fixtureVideoHost + "/videogoodput",
	} {
		if got := parseYouTubePlayer(`"probeUrl":` + fmt.Sprintf("%q", resource)); got.host != "" || got.sample != nil {
			t.Fatalf("out-of-scope resource admitted: %s", resource)
		}
	}
	plain := parseYouTubePlayer(`"serverAbrStreamingUrl":"https://` + fixtureVideoHost + `/videoplayback?signature=other"`)
	if plain.host != fixtureVideoHost || plain.sample != nil || googleVideoMapping("198.18.0.3 => muc12s10\n") != fixtureVideoHost ||
		googleVideoMapping("198.18.0.3 => localhost.invalid") != "" {
		t.Fatalf("unexpected host-only discovery: %+v", plain)
	}
}

func TestYouTubeDiscoveryBodyHasWireAndDecodedBudgets(t *testing.T) {
	var packed bytes.Buffer
	encoder := gzip.NewWriter(&packed)
	_, _ = io.WriteString(encoder, strings.Repeat("x", 50*1024))
	if err := encoder.Close(); err != nil {
		t.Fatal(err)
	}
	raw := &io.LimitedReader{R: &packed}
	response := &http.Response{Body: io.NopCloser(raw), Header: http.Header{"Content-Encoding": {"gzip"}}}
	got := readYouTubeDiscovery(response, raw, 256)
	if len(got) != 256 || raw.N > 256+maxTransferFramingBytes {
		t.Fatalf("discovery exceeded its byte budget: %d %d", len(got), raw.N)
	}
}

func TestYouTubeHTTP200PageDoesNotProveADataSample(t *testing.T) {
	row := Result{Cell: Cell{Probe: YouTubeCDN}, Status: HTTPResponse, Stage: StageHTTP, HTTPStatus: 200, TLSVerified: true}
	raw := &io.LimitedReader{R: strings.NewReader("<html>unexpected response</html>")}
	response := &http.Response{Body: io.NopCloser(raw), Header: http.Header{"Content-Type": {"text/html; charset=utf-8"}}}
	receiveYouTubeSample(&row, response, raw)
	if row.positive() || row.Stage != StageHTTP || row.Status != Unobservable || row.Reason != "youtube_cdn_non_media_response" || row.BodyBytes != 0 {
		t.Fatalf("page counted as a media sample: %+v", row)
	}
	row.Status, row.BodyBytes, row.TLSVerified = HTTPResponse, 64, false
	if row.positive() {
		t.Fatal("an unverified connection is not a media sample")
	}
}

func TestYouTubeCDNUsesTheSameAdmittedPathForDiscoveryAndVideoSample(t *testing.T) {
	cert, roots := fixtureTLSNames(t, "www.youtube.com", fixtureVideoHost)
	nodeAddress := netip.MustParseAddr("192.0.2.20")
	pl := `{"probeUrl":"https://` + fixtureVideoHost + `/videogoodput?id=fixture\u0026signature=sample-token"}`
	for _, mode := range []Mode{Panel, Outbound, HostBaseline} {
		t.Run(string(mode), func(t *testing.T) {
			var lookups, dials []string
			evidence := SocketEvidence{Egress: "fixture-egress"}
			if mode == HostBaseline {
				evidence = SocketEvidence{Interface: "fixture0", OutsidePanel: true}
			}
			path := Path{Evidence: PathEvidence{Mode: mode}, Current: func(ctx context.Context) error { return ctx.Err() }}
			path.Resolve = func(_ context.Context, host string, family Family, probe Probe) (Resolution, error) {
				lookups = append(lookups, host)
				if family != IPv4 || probe != DNS {
					t.Errorf("unexpected DNS mode: %s %s", family, probe)
				}
				addr := fixtureAddr
				if host == fixtureVideoHost {
					addr = nodeAddress
				}
				return Resolution{Addresses: []netip.Addr{addr}, Context: "fixture-resolver", Socket: evidence}, nil
			}
			dial := func(dst netip.AddrPort) (net.Conn, <-chan struct{}) {
				dials = append(dials, dst.String())
				host, requestURI, body := "www.youtube.com", "/watch?v=dQw4w9WgXcQ&hl=en", pl
				if dst.Addr() == nodeAddress {
					host, requestURI, body = fixtureVideoHost, "/videogoodput?id=fixture&signature=sample-token", "sampled-video-data"
				}
				return youtubePeer(t, &cert, host, requestURI, 200, body)
			}
			if mode == Panel {
				path.DialNamedStream = func(_ context.Context, host string, dst netip.AddrPort) (net.Conn, func() (SocketEvidence, error), error) {
					conn, requestSeen := dial(dst)
					egress := "fixture-player-route"
					if host == fixtureVideoHost {
						egress = "fixture-media-route"
					}
					return conn, func() (SocketEvidence, error) {
						select {
						case <-requestSeen:
							return SocketEvidence{Egress: egress}, nil
						default:
							return SocketEvidence{}, ErrPanelRouteUnobserved
						}
					}, nil
				}
			} else {
				path.DialTCP = func(_ context.Context, dst netip.AddrPort) (net.Conn, SocketEvidence, error) {
					conn, _ := dial(dst)
					return conn, evidence, nil
				}
			}
			row := Result{Cell: Cell{Probe: YouTubeCDN}, TargetRef: "configured-media-target"}
			probeYouTubeCDN(t.Context(), &row, path, IPv4, func(ip netip.Addr) bool { return ip == fixtureAddr || ip == nodeAddress }, roots)
			if !slices.Equal(lookups, []string{"www.youtube.com", fixtureVideoHost}) || !slices.Equal(dials, []string{"192.0.2.10:443", "192.0.2.20:443"}) {
				t.Fatalf("probe used another endpoint or path: %v %v", lookups, dials)
			}
			if row.Status != HTTPResponse || !row.TLSVerified || row.Stage != StageTransfer || row.CDNSource != "player" || row.CDNHost != fixtureVideoHost ||
				row.BodyBytes != int64(len("sampled-video-data")) || row.AttemptedAddress != nodeAddress.String() || !row.positive() || row.Socket == nil {
				t.Fatalf("incorrect media observations: %+v", row)
			}
			if mode == Panel && (!row.Socket.RouteSelectionOnly || row.Socket.Egress != "fixture-media-route") {
				t.Fatalf("lost actual CDN dispatch or invented TCP evidence: %+v", row.Socket)
			}
			history, err := json.Marshal(historyResult(row))
			if err != nil || bytes.Contains(history, []byte("sample-token")) || bytes.Contains(history, []byte(fixtureVideoHost)) ||
				bytes.Contains(history, []byte(nodeAddress.String())) || row.CDNRef == "" {
				t.Fatalf("history leaked media route details: %s (%v)", history, err)
			}
			redacted := (Report{Results: []Result{row}}).Redacted()
			if redacted.Results[0].CDNHost != "" || row.CDNHost != fixtureVideoHost {
				t.Fatal("redaction retained the dynamic name or changed the live report")
			}
		})
	}
}

func TestYouTubeMappingNeverReplacesPolicyOrClaimsPlayback(t *testing.T) {
	cert, roots := fixtureTLSNames(t, "www.youtube.com", "redirector.gvt1.com", fixtureVideoHost)
	for _, tt := range []struct {
		name, action, source, reason string
		status                       Code
		stage                        Stage
		dials                        int
	}{
		{"verified mapping TLS only", "mapping_tls", "mapping_https", "youtube_cdn_tls_only", Unobservable, StageTLS, 3},
		{"plain mapping labeled unverified", "mapping_plain", "mapping_http", "youtube_cdn_tls_only", Unobservable, StageTLS, 4},
		{"mixed address set rejected before socket", "mixed", "mapping_https", "dns_or_literal_address_not_public", Rejected, StageDNS, 2},
		{"core retired during discovery", "retired", "", string(ErrGenerationChanged), Unobservable, StageDiscovery, 1},
		{"cancel closes discovery socket", "cancel", "", "youtube_cdn_not_discovered", Unobservable, StageDiscovery, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			var currentHost string
			dials := 0
			path := Path{Evidence: PathEvidence{Mode: Outbound}, Current: func(ctx context.Context) error {
				if dials > 0 && tt.action == "retired" {
					return ErrGenerationChanged
				}
				return ctx.Err()
			}}
			path.Resolve = func(_ context.Context, host string, _ Family, _ Probe) (Resolution, error) {
				currentHost = host
				result := Resolution{Addresses: []netip.Addr{fixtureAddr}, Context: "fixture-resolver"}
				if host == fixtureVideoHost && tt.action == "mixed" {
					result.Addresses = append(result.Addresses, netip.MustParseAddr("fd00::5"))
				}
				return result, nil
			}
			path.DialTCP = func(_ context.Context, dst netip.AddrPort) (net.Conn, SocketEvidence, error) {
				dials++
				if dst.Addr() != fixtureAddr || (dst.Port() == 80) != (currentHost == youtubeMediaTarget) {
					t.Fatalf("unadmitted mapping or media connection: %v", dst)
				}
				var conn net.Conn
				switch currentHost {
				case "www.youtube.com":
					if tt.action == "cancel" {
						client, peer := net.Pipe()
						closed := make(chan bool, 1)
						go func() {
							defer peer.Close()
							_ = peer.SetDeadline(time.Now().Add(time.Second))
							if _, err := peer.Read(make([]byte, 512)); err != nil {
								closed <- false
								return
							}
							cancel()
							_, err := io.Copy(io.Discard, peer)
							closed <- err == nil
						}()
						t.Cleanup(func() {
							_ = client.Close()
							if !<-closed {
								t.Error("cancellation did not close the in-flight stream")
							}
						})
						conn = client
					} else {
						// A redirect is recorded by the HTTP exchange, never followed.
						conn, _ = youtubePeer(t, &cert, currentHost, "/watch?v=dQw4w9WgXcQ&hl=en", 302, "")
					}
				case "redirector.gvt1.com":
					status := 200
					if tt.action == "mapping_plain" {
						status = 503
					}
					conn, _ = youtubePeer(t, &cert, currentHost, "/report_mapping?di=no", status, "198.18.0.3 => muc12s10\n")
				case youtubeMediaTarget:
					conn, _ = youtubePeer(t, nil, currentHost, "/report_mapping?di=no", 200, "198.18.0.3 => muc12s10\n")
				case fixtureVideoHost:
					conn, _ = youtubePeer(t, &cert, currentHost, "", 0, "")
				default:
					t.Fatalf("unexpected discovery destination: %s", currentHost)
				}
				return conn, SocketEvidence{}, nil
			}
			row := Result{Cell: Cell{Probe: YouTubeCDN}}
			probeYouTubeCDN(ctx, &row, path, IPv4, func(ip netip.Addr) bool { return ip == fixtureAddr }, roots)
			if row.positive() || row.Proof != nil || row.Stage != tt.stage || row.Status != tt.status || row.Reason != tt.reason ||
				row.CDNSource != tt.source || row.HTTPStatus != 0 || dials != tt.dials {
				t.Fatalf("overstated observation or wrong scope (dials %d): %+v", dials, row)
			}
		})
	}
}

func youtubePeer(t *testing.T, certificate *tls.Certificate, host, requestURI string, status int, body string) (net.Conn, <-chan struct{}) {
	t.Helper()
	client, peer := net.Pipe()
	observed := make(chan struct{})
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = client.Close()
		<-done
	})
	go func() {
		defer close(done)
		defer peer.Close()
		var stream net.Conn = peer
		if certificate != nil {
			tlsStream := tls.Server(peer, &tls.Config{Certificates: []tls.Certificate{*certificate}, NextProtos: []string{"http/1.1"}})
			if err := tlsStream.Handshake(); err != nil {
				t.Error(err)
				return
			}
			if tlsStream.ConnectionState().ServerName != host {
				t.Errorf("wrong admitted SNI: %q", tlsStream.ConnectionState().ServerName)
			}
			stream = tlsStream
		}
		if requestURI == "" {
			if _, err := http.ReadRequest(bufio.NewReader(stream)); err == nil {
				t.Error("TLS-only fixture received an HTTP request")
			}
			return
		}
		request, err := http.ReadRequest(bufio.NewReader(stream))
		if err != nil || request.Method != http.MethodGet || request.Host != host || request.URL.RequestURI() != requestURI {
			t.Errorf("wrong on-wire request: %+v (%v)", request, err)
			return
		}
		if host == "www.youtube.com" && (request.UserAgent() != youtubeWatchUserAgent || request.Header.Get("Accept-Language") != "en-US,en;q=0.8") {
			t.Errorf("watch request lacked its expected HTTP profile: %v", request.Header)
		}
		close(observed)
		_, _ = fmt.Fprintf(stream, "HTTP/1.1 %d Fixture\r\nLocation: https://not-an-admitted-target.invalid/\r\nContent-Length: %d\r\n\r\n%s", status, len(body), body)
	}()
	return client, observed
}
