package ratelimit

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

// Limiter enforces per-IP sliding-window rate limits backed by Redis (with local memory fallback).
type Limiter struct {
	client *redis.Client
	mu     sync.Mutex
	local  map[string][]time.Time
}

func NewLimiter(redisAddr string) *Limiter {
	var client *redis.Client
	if redisAddr != "" {
		c := redis.NewClient(&redis.Options{Addr: redisAddr})
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := c.Ping(ctx).Err(); err == nil {
			client = c
		}
	}
	return &Limiter{
		client: client,
		local:  make(map[string][]time.Time),
	}
}

// Allow checks if an IP is within the configured request limit inside the window.
// Returns (allowed, rateRatio).
func (l *Limiter) Allow(ctx context.Context, orgID int, ip string, limit int, windowSec int) (bool, float64) {
	if limit <= 0 {
		limit = 60
	}
	if windowSec <= 0 {
		windowSec = 60
	}
	key := fmt.Sprintf("gw_rl:%d:%s", orgID, ip)

	if l.client != nil {
		now := float64(time.Now().UnixNano()) / 1e9
		cutoff := fmt.Sprintf("%f", now-float64(windowSec))
		pipe := l.client.TxPipeline()
		pipe.ZRemRangeByScore(ctx, key, "0", cutoff)
		pipe.ZAdd(ctx, key, redis.Z{Score: now, Member: fmt.Sprintf("%d", time.Now().UnixNano())})
		countCmd := pipe.ZCard(ctx, key)
		pipe.Expire(ctx, key, time.Duration(windowSec+5)*time.Second)
		if _, err := pipe.Exec(ctx); err == nil {
			count := int(countCmd.Val())
			ratio := float64(count) / float64(limit)
			return count <= limit, ratio
		}
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-time.Duration(windowSec) * time.Second)
	timestamps := l.local[key]
	kept := timestamps[:0]
	for _, ts := range timestamps {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	l.local[key] = kept
	ratio := float64(len(kept)) / float64(limit)
	return len(kept) <= limit, ratio
}
