package xray

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/encoding/protowire"
)

const StatsAPITag = "__xray_api__"

const statsRPCMethod = "/v2ray.core.app.stats.command.StatsService/QueryStats"
const observatoryRPCMethod = "/v2ray.core.app.observatory.command.ObservatoryService/GetOutboundStatus"

// rawBytesCodec passes []byte through grpc.Invoke unchanged. Named "proto" so
// xray's gRPC server accepts the Content-Type header.
type rawBytesCodec struct{}

func (rawBytesCodec) Marshal(v any) ([]byte, error) {
	if b, ok := v.([]byte); ok {
		return b, nil
	}
	return nil, nil
}

func (rawBytesCodec) Unmarshal(data []byte, v any) error {
	if bp, ok := v.(*[]byte); ok {
		*bp = append((*bp)[:0], data...)
	}
	return nil
}

func (rawBytesCodec) Name() string { return "proto" }

type TagTraffic struct {
	Tag         string
	Direction   string // inbound_uplink | inbound_downlink | outbound_uplink | outbound_downlink
	DeltaBytes  int64
	TimestampMs int64
}

type StatsCollector struct {
	addr     string
	conn     *grpc.ClientConn
	prev     map[string]int64
	interval time.Duration
	out      chan []TagTraffic
}

func newStatsCollector(addr string, interval time.Duration, out chan []TagTraffic) *StatsCollector {
	return &StatsCollector{
		addr:     addr,
		prev:     make(map[string]int64),
		interval: interval,
		out:      out,
	}
}

func (sc *StatsCollector) Start(ctx context.Context) {
	ticker := time.NewTicker(sc.interval)
	defer ticker.Stop()
	defer func() {
		if sc.conn != nil {
			sc.conn.Close()
			sc.conn = nil
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			sc.tick(ctx)
		}
	}
}

func (sc *StatsCollector) tick(ctx context.Context) {
	if sc.conn == nil {
		conn, err := grpc.NewClient(sc.addr,
			grpc.WithTransportCredentials(insecure.NewCredentials()),
		)
		if err != nil {
			return
		}
		sc.conn = conn
	}

	raw, err := sc.queryStats(ctx)
	if err != nil {
		sc.conn.Close()
		sc.conn = nil
		return
	}

	now := time.Now().UnixMilli()
	var batch []TagTraffic
	for name, val := range raw {
		dir, ok := parseStatName(name)
		if !ok {
			continue
		}
		prev, seen := sc.prev[name]
		sc.prev[name] = val
		if !seen {
			continue
		}
		delta := val - prev
		if delta < 0 {
			delta = 0
		}
		batch = append(batch, TagTraffic{
			Tag:         statTag(name),
			Direction:   dir,
			DeltaBytes:  delta,
			TimestampMs: now,
		})
	}

	if len(batch) == 0 {
		return
	}
	select {
	case sc.out <- batch:
	default:
		slog.Warn("stats collector output channel full, dropping batch")
	}
}

func (sc *StatsCollector) queryStats(ctx context.Context) (map[string]int64, error) {
	req := []byte{}
	var respBytes []byte
	tctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	err := sc.conn.Invoke(tctx, statsRPCMethod, req, &respBytes,
		grpc.ForceCodec(rawBytesCodec{}),
	)
	if err != nil {
		return nil, err
	}
	return decodeQueryStatsResponse(respBytes), nil
}

func decodeQueryStatsResponse(b []byte) map[string]int64 {
	result := make(map[string]int64)
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			break
		}
		b = b[n:]
		if num == 1 && typ == protowire.BytesType {
			statBytes, n2 := protowire.ConsumeBytes(b)
			if n2 < 0 {
				break
			}
			b = b[n2:]
			name, value := decodeStat(statBytes)
			if name != "" {
				result[name] = value
			}
			continue
		}
		n2 := protowire.ConsumeFieldValue(num, typ, b)
		if n2 < 0 {
			break
		}
		b = b[n2:]
	}
	return result
}

func decodeStat(b []byte) (name string, value int64) {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			break
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			s, sn := protowire.ConsumeBytes(b)
			if sn < 0 {
				return
			}
			name = string(s)
			b = b[sn:]
		case num == 2 && typ == protowire.VarintType:
			v, vn := protowire.ConsumeVarint(b)
			if vn < 0 {
				return
			}
			value = int64(v)
			b = b[vn:]
		default:
			n2 := protowire.ConsumeFieldValue(num, typ, b)
			if n2 < 0 {
				return
			}
			b = b[n2:]
		}
	}
	return
}

func parseStatName(name string) (direction string, ok bool) {
	parts := strings.Split(name, ">>>")
	if len(parts) != 4 || parts[2] != "traffic" {
		return "", false
	}
	side := parts[0]
	dir := parts[3]
	if (side != "inbound" && side != "outbound") || (dir != "uplink" && dir != "downlink") {
		return "", false
	}
	return side + "_" + dir, true
}

func statTag(name string) string {
	parts := strings.Split(name, ">>>")
	if len(parts) < 2 {
		return name
	}
	return parts[1]
}

// OutboundStatus is the health result for one observed outbound.
type OutboundStatus struct {
	Tag   string
	Alive bool
	RTTMs int64
}

// QueryObservatory calls xray's GetOutboundStatus RPC and returns health for all
// observed outbounds. Uses the same rawBytesCodec trick as QueryStats.
func QueryObservatory(ctx context.Context, conn *grpc.ClientConn) ([]OutboundStatus, error) {
	req := []byte{}
	var respBytes []byte
	tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	err := conn.Invoke(tctx, observatoryRPCMethod, req, &respBytes,
		grpc.ForceCodec(rawBytesCodec{}),
	)
	if err != nil {
		return nil, err
	}
	return decodeObservatoryResponse(respBytes), nil
}

// decodeObservatoryResponse decodes GetOutboundStatusResponse.
// Schema: message GetOutboundStatusResponse { repeated ObservationResult status = 1; }
func decodeObservatoryResponse(b []byte) []OutboundStatus {
	var results []OutboundStatus
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			break
		}
		b = b[n:]
		if num == 1 && typ == protowire.BytesType {
			sub, n2 := protowire.ConsumeBytes(b)
			if n2 < 0 {
				break
			}
			b = b[n2:]
			results = append(results, decodeObservationResult(sub))
			continue
		}
		n2 := protowire.ConsumeFieldValue(num, typ, b)
		if n2 < 0 {
			break
		}
		b = b[n2:]
	}
	return results
}

// decodeObservationResult decodes one ObservationResult message.
// Field 1: outbound_tag (bytes), field 3: alive (varint bool), field 4: delay ms (varint).
func decodeObservationResult(b []byte) OutboundStatus {
	var s OutboundStatus
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			break
		}
		b = b[n:]
		switch {
		case num == 1 && typ == protowire.BytesType:
			v, n2 := protowire.ConsumeBytes(b)
			if n2 < 0 {
				return s
			}
			s.Tag = string(v)
			b = b[n2:]
		case num == 3 && typ == protowire.VarintType:
			v, n2 := protowire.ConsumeVarint(b)
			if n2 < 0 {
				return s
			}
			s.Alive = v != 0
			b = b[n2:]
		case num == 4 && typ == protowire.VarintType:
			v, n2 := protowire.ConsumeVarint(b)
			if n2 < 0 {
				return s
			}
			s.RTTMs = int64(v)
			b = b[n2:]
		default:
			n2 := protowire.ConsumeFieldValue(num, typ, b)
			if n2 < 0 {
				return s
			}
			b = b[n2:]
		}
	}
	return s
}
