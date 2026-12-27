// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// These tests wait the real 20, 60 and 90 seconds on synctest's clock, so they cost no time. The
// nodes are pipes: nothing here touches a network.

// doorNode answers one connection. at is the time since the test began.
type doorNode func(ctx context.Context, at time.Duration) (net.Conn, error)

type doorRig struct {
	u     *upstream
	start time.Time
	asked map[string]*atomic.Int32
}

func newDoorRig(nodes map[string]doorNode, order ...string) *doorRig {
	r := &doorRig{start: time.Now(), asked: map[string]*atomic.Int32{}}
	for name := range nodes {
		r.asked[name] = &atomic.Int32{}
	}
	r.u = &upstream{
		host:    order[0] + ":443",
		auth:    "Basic x",
		tlsConf: anyCertTLS(),
		dialTO:  DoorBudget,
		lookup:  func(_ context.Context, host string) ([]string, error) { return []string{host}, nil },
		dialTCP: func(ctx context.Context, _, addr string) (net.Conn, error) {
			name := strings.TrimSuffix(addr, ":443")
			r.asked[name].Add(1)
			return nodes[name](ctx, time.Since(r.start))
		},
	}
	for _, name := range order[1:] {
		r.u.alternates = append(r.u.alternates, name+":443")
	}
	return r
}

func (r *doorRig) dial(ctx context.Context) (net.Conn, error, time.Duration) {
	c, err := r.u.Dial(ctx, "example.com:443")
	return c, err, time.Since(r.start)
}

func refuses(context.Context, time.Duration) (net.Conn, error) {
	return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
}

// accepts is a connection a node took; serve is what the node does with it.
func accepts(serve func(net.Conn)) (net.Conn, error) {
	client, node := net.Pipe()
	go func() {
		defer node.Close()
		serve(node)
	}()
	return client, nil
}

// speaks is a node that does TLS after quiet, and answers the CONNECT with reply after hold.
func speaks(t *testing.T, quiet, hold time.Duration, reply string) doorNode {
	// A session ticket would be written while the client writes too, and a pipe holds nothing.
	conf := &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, SessionTicketsDisabled: true}
	return func(context.Context, time.Duration) (net.Conn, error) {
		return accepts(func(c net.Conn) {
			time.Sleep(quiet)
			s := tls.Server(c, conf)
			if _, err := http.ReadRequest(bufio.NewReader(s)); err != nil {
				return
			}
			left := make(chan struct{}) // the client closed it
			go func() {
				defer close(left)
				_, _ = io.Copy(io.Discard, s)
			}()
			select {
			case <-time.After(hold):
				_, _ = io.WriteString(s, "HTTP/1.1 "+reply+"\r\n\r\n")
				<-left
			case <-left:
			}
		})
	}
}

// opensAt is before until the time open, and then after.
func opensAt(open time.Duration, before, after doorNode) doorNode {
	return func(ctx context.Context, at time.Duration) (net.Conn, error) {
		if at < open {
			return before(ctx, at)
		}
		return after(ctx, at)
	}
}

func silent(context.Context, time.Duration) (net.Conn, error) {
	return accepts(func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
}

const (
	carries = "200 Connection Established"
	busy20  = "503 Service Unavailable\r\nRetry-After: 20\r\nContent-Length: 0"
	busy90  = "503 Service Unavailable\r\nRetry-After: 90\r\nContent-Length: 0" // the whole budget
)

func TestTheStreamWaitsForAnEgressThatIsNotReadyYet(t *testing.T) {
	for _, c := range []struct {
		name      string
		node      func(*testing.T) doorNode
		from, to  time.Duration
		mostAsked int32
	}{
		{"it says 503 and when to come back", func(t *testing.T) doorNode {
			return opensAt(20*time.Second, speaks(t, 0, 0, busy20), speaks(t, 0, 0, carries))
		}, 20 * time.Second, 21 * time.Second, 2},
		{"it names a time behind the budget and is ready before", func(t *testing.T) doorNode {
			return opensAt(40*time.Second, speaks(t, 0, 0, busy90), speaks(t, 0, 0, carries))
		}, 85 * time.Second, 85 * time.Second, 2},
		{"it accepts and is silent before TLS", func(t *testing.T) doorNode {
			return speaks(t, 60*time.Second, 0, carries)
		}, 60 * time.Second, 60 * time.Second, 1},
		{"it holds the CONNECT", func(t *testing.T) doorNode {
			return speaks(t, 0, 60*time.Second, carries)
		}, 60 * time.Second, 60 * time.Second, 1},
		{"it refuses", func(t *testing.T) doorNode {
			return opensAt(20*time.Second, refuses, speaks(t, 0, 0, carries))
		}, 20 * time.Second, 26 * time.Second, 15},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newDoorRig(map[string]doorNode{"one": c.node(t)}, "one")
				conn, err, took := r.dial(t.Context())
				if err != nil {
					t.Fatalf("after %s: %v", took, err)
				}
				_ = conn.Close()
				if took < c.from || took > c.to {
					t.Errorf("it took %s, want %s to %s", took, c.from, c.to)
				}
				if n := r.asked["one"].Load(); n > c.mostAsked {
					t.Errorf("the node was asked %d times, want at most %d", n, c.mostAsked)
				}
			})
		})
	}
}

func TestTheWaitForTheEgressHasAnEnd(t *testing.T) {
	for _, c := range []struct {
		name string
		node func(*testing.T) doorNode
		from time.Duration
		want string
	}{
		{"it always refuses", func(*testing.T) doorNode { return refuses }, 84 * time.Second,
			"cannot reach the Whisper egress"},
		{"it always names a time behind the budget", func(t *testing.T) doorNode { return speaks(t, 0, 0, busy90) },
			85 * time.Second, "the Whisper egress is not ready to take the connection yet"},
		{"it is silent for good", func(*testing.T) doorNode { return silent }, 90 * time.Second,
			"TLS handshake to the Whisper egress failed"},
		{"it never answers the CONNECT", func(t *testing.T) doorNode { return speaks(t, 0, time.Hour, carries) },
			90 * time.Second, "the Whisper egress did not answer the CONNECT within 1m30s"},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newDoorRig(map[string]doorNode{"one": c.node(t)}, "one")
				conn, err, took := r.dial(t.Context())
				if conn != nil || err == nil || err.Error() != c.want || isRetryable(err) {
					t.Fatalf("Dial = (%v, %v), want %q", conn, err, c.want)
				}
				if took < c.from || took > DoorBudget {
					t.Errorf("it gave up after %s, want %s to %s", took, c.from, DoorBudget)
				}
			})
		})
	}
}

// Waiting cures none of these, so the program hears at once, as before.
func TestWhatWaitingCannotCureEndsAtOnce(t *testing.T) {
	fails := func(err error) func(*testing.T) doorNode {
		return func(*testing.T) doorNode {
			return func(context.Context, time.Duration) (net.Conn, error) { return nil, err }
		}
	}
	says := func(reply string) func(*testing.T) doorNode {
		return func(t *testing.T) doorNode { return speaks(t, 0, 0, reply) }
	}
	for name, node := range map[string]func(*testing.T) doorNode{
		"the name does not resolve": fails(&net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host"}}),
		"no route":                  fails(&net.OpError{Op: "dial", Err: syscall.ENETUNREACH}),
		"the token is refused":      says("407 Proxy Authentication Required\r\nContent-Length: 0"),
		"the target is refused":     says("403 Forbidden\r\nContent-Length: 0"),
		"the target did not answer": says("502 Bad Gateway\r\nContent-Length: 0"),
		"it is not TLS": func(*testing.T) doorNode {
			return func(context.Context, time.Duration) (net.Conn, error) {
				return accepts(func(c net.Conn) {
					_, _ = c.Read(make([]byte, 4096))
					_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\n\r\n")
				})
			}
		},
		"a firewall here forbids it": fails(&net.OpError{Op: "dial", Err: syscall.EACCES}),
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newDoorRig(map[string]doorNode{"one": node(t)}, "one")
				conn, err, took := r.dial(t.Context())
				if conn != nil || err == nil {
					t.Fatalf("Dial = (%v, %v), want (nil, an error)", conn, err)
				}
				if n := r.asked["one"].Load(); took > time.Second || n != 1 {
					t.Errorf("it took %s and %d tries, want one try and no wait", took, n)
				}
			})
		})
	}
}

// Two nodes: the one that named a time is left alone until then, the other one is asked meanwhile,
// and a silent node does not keep the stream from a good one for the whole budget.
func TestOneNodeNotReadyDoesNotHoldTheOther(t *testing.T) {
	t.Run("one named a time, the other opens first", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDoorRig(map[string]doorNode{
				"one": speaks(t, 0, 0, busy20),
				"two": opensAt(3*time.Second, refuses, speaks(t, 0, 0, carries)),
			}, "one", "two")
			conn, err, took := r.dial(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.Close()
			if n := r.asked["one"].Load(); n != 1 || took > 8*time.Second {
				t.Errorf("the node with a time was asked %d times, and it took %s", n, took)
			}
		})
	})
	t.Run("one named a late time, the other always refuses", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDoorRig(map[string]doorNode{
				"one": opensAt(40*time.Second, speaks(t, 0, 0, busy90), speaks(t, 0, 0, carries)),
				"two": refuses,
			}, "one", "two")
			conn, err, took := r.dial(t.Context())
			if err != nil {
				t.Fatalf("after %s: %v", took, err)
			}
			_ = conn.Close()
			if n := r.asked["one"].Load(); n != 2 || took != 85*time.Second {
				t.Errorf("the node with a time was asked %d times, and it took %s, want 2 and 85s", n, took)
			}
		})
	})
	t.Run("one is silent, the other is good", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDoorRig(map[string]doorNode{"one": silent, "two": speaks(t, 0, 0, carries)}, "one", "two")
			conn, err, took := r.dial(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.Close()
			if took > DoorBudget/doorShare {
				t.Errorf("the silent node cost %s", took)
			}
		})
	})
}

func TestTheWaitEndsWhenTheProgramHangsUp(t *testing.T) {
	for name, node := range map[string]func(*testing.T) doorNode{
		"between two tries":  func(*testing.T) doorNode { return refuses },
		"before TLS":         func(*testing.T) doorNode { return silent },
		"behind the CONNECT": func(t *testing.T) doorNode { return speaks(t, 0, time.Hour, carries) },
		"until a named time": func(t *testing.T) doorNode { return speaks(t, 0, 0, busy20) },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newDoorRig(map[string]doorNode{"one": node(t)}, "one")
				p := &Proxy{dialer: r.u}
				program, local := net.Pipe()
				defer local.Close()
				go func() {
					time.Sleep(10 * time.Second)
					_ = program.Close()
				}()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				conn, err := p.dialWatched(ctx, cancel, local, bufio.NewReader(local), "example.com:443")
				if conn != nil || !errors.Is(err, errGivenUp) {
					t.Fatalf("the dial ended with (%v, %v)", conn, err)
				}
				if took := time.Since(r.start); took != 10*time.Second {
					t.Errorf("the program left at 10s and the wait ended at %s", took)
				}
				p.noteDialFailure(err)
				if why, _ := p.LastDialFailure(); why != "" {
					t.Errorf("a program that left is no fault of the egress: %q", why)
				}
			})
		})
	}
}

// With every place taken a stream does not wait: it fails as streams did before there was a wait.
func TestNoMoreThanSoManyStreamsWait(t *testing.T) {
	for _, c := range []struct {
		name string
		node func(*testing.T) doorNode
		took time.Duration
		want string
	}{
		{"the node refuses", func(*testing.T) doorNode { return refuses }, 0, "cannot reach the Whisper egress"},
		{"the node is silent", func(*testing.T) doorNode { return silent }, 30 * time.Second,
			"TLS handshake to the Whisper egress failed"},
		{"the node holds the CONNECT", func(t *testing.T) doorNode { return speaks(t, 0, time.Hour, carries) },
			30 * time.Second, "the Whisper egress did not answer the CONNECT within 30s"},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newDoorRig(map[string]doorNode{"one": c.node(t)}, "one")
				r.u.waiting.Store(doorMostWaiting)
				conn, err, took := r.dial(t.Context())
				if conn != nil || err == nil || err.Error() != c.want || took != c.took {
					t.Errorf("Dial = (%v, %v) after %s, want %q after %s", conn, err, took, c.want, c.took)
				}
				if n := r.u.waiting.Load(); n != doorMostWaiting {
					t.Errorf("a stream that did not wait left the count at %d", n)
				}
			})
		})
	}
	t.Run("one more than may wait", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newDoorRig(map[string]doorNode{"one": refuses}, "one")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var atOnce atomic.Int32
			var all sync.WaitGroup
			for range doorMostWaiting + 1 {
				all.Go(func() {
					if _, err, took := r.dial(ctx); err != nil && took == 0 {
						atOnce.Add(1)
					}
				})
			}
			time.Sleep(time.Second)
			if n, w := atOnce.Load(), r.u.waiting.Load(); n != 1 || w != doorMostWaiting {
				t.Errorf("%d failed at once and %d wait, want 1 and %d", n, w, doorMostWaiting)
			}
			cancel()
			all.Wait()
			if w := r.u.waiting.Load(); w != 0 {
				t.Errorf("%d places are still taken", w)
			}
		})
	})
}

// What a program sent ahead of the answer arrives, and the end of its sending is no hang-up.
func TestDataSentAheadOfTheAnswerIsKept(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newDoorRig(map[string]doorNode{"one": opensAt(20*time.Second, refuses, speaks(t, 0, 0, carries))}, "one")
		p := &Proxy{dialer: r.u}
		program, local := net.Pipe()
		defer local.Close()
		go func() {
			_, _ = io.WriteString(program, "hello")
			_ = program.Close()
		}()
		br := bufio.NewReader(local)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		conn, err := p.dialWatched(ctx, cancel, local, br, "example.com:443")
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
		if got, _ := io.ReadAll(br); string(got) != "hello" {
			t.Errorf("the data that was sent ahead reads %q", got)
		}
	})
}

// The reason is there while the stream still waits, for a program that gives up before we do.
func TestTheReasonOfAWaitCanBeRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newDoorRig(map[string]doorNode{"one": refuses}, "one")
		var why []string
		r.u.onWait = func(err error) { why = append(why, err.Error()) }
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		_, _, _ = r.dial(ctx)
		if len(why) == 0 || why[0] != "cannot reach the Whisper egress" {
			t.Errorf("the reasons told while it waited: %q", why)
		}
	})
}

func TestRetryAfterIsSecondsOrADate(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	for v, want := range map[string]time.Duration{
		"":                              0,
		"0":                             0,
		"7":                             7 * time.Second,
		" 7 ":                           7 * time.Second,
		"-3":                            0,
		"soon":                          0,
		"4000000000":                    time.Hour,
		"99999999999999999999":          0,
		"Sat, 26 Dec 2026 12:00:30 GMT": 30 * time.Second,
		"Sat, 26 Dec 2026 11:00:00 GMT": 0,
	} {
		if got := parseRetryAfter(v, now); got != want {
			t.Errorf("Retry-After %q is %s, want %s", v, got, want)
		}
	}
}
