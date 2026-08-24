package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

// CachedStore wraps a Store with Redis-based session caching.
type CachedStore struct {
	Store
	Redis *redis.Client
}

// NewCachedStore creates a new CachedStore.
func NewCachedStore(store Store, rdb *redis.Client) *CachedStore {
	return &CachedStore{
		Store: store,
		Redis: rdb,
	}
}

func (s *CachedStore) sessionKey(id string) string {
	return fmt.Sprintf("sv:sess:%s", id)
}

func (s *CachedStore) CreateSession(ctx context.Context, session Session) error {
	// 1. Create in permanent store
	if err := s.Store.CreateSession(ctx, session); err != nil {
		return err
	}

	// 2. Cache in Redis
	if s.Redis != nil {
		data, _ := json.Marshal(session)
		ttl := time.Until(session.ExpiresAt)
		if ttl > 0 {
			_ = s.Redis.Set(ctx, s.sessionKey(session.ID), data, ttl).Err()
		}
	}

	return nil
}

func (s *CachedStore) GetSession(ctx context.Context, id string) (*Session, error) {
	// 1. Check Redis Cache First
	if s.Redis != nil {
		val, err := s.Redis.Get(ctx, s.sessionKey(id)).Result()
		if err == nil {
			var sess Session
			if err := json.Unmarshal([]byte(val), &sess); err == nil {
				return &sess, nil
			}
		}
	}

	// 2. Fallback to Store
	sess, err := s.Store.GetSession(ctx, id)
	if err != nil {
		return nil, err
	}

	// 3. Re-fill Cache if found
	if s.Redis != nil && sess != nil {
		data, _ := json.Marshal(sess)
		ttl := time.Until(sess.ExpiresAt)
		if ttl > 0 {
			_ = s.Redis.Set(ctx, s.sessionKey(sess.ID), data, ttl).Err()
		}
	}

	return sess, nil
}

func (s *CachedStore) DeleteSession(ctx context.Context, id string) error {
	// 1. Invalidate Cache
	if s.Redis != nil {
		_ = s.Redis.Del(ctx, s.sessionKey(id)).Err()
	}

	// 2. Delete from permanent store
	return s.Store.DeleteSession(ctx, id)
}

func (s *CachedStore) InvalidateAllSessions(ctx context.Context) error {
	// 1. Invalidate ALL redis session keys
	if s.Redis != nil {
		iter := s.Redis.Scan(ctx, 0, "sv:sess:*", 0).Iterator()
		for iter.Next(ctx) {
			_ = s.Redis.Del(ctx, iter.Val()).Err()
		}
	}

	// 2. Delete from permanent store
	return s.Store.InvalidateAllSessions(ctx)
}

func (s *CachedStore) RotateSession(ctx context.Context, oldID, newID string, expiresAt time.Time) error {
	// 1. Perform in permanent store
	if err := s.Store.RotateSession(ctx, oldID, newID, expiresAt); err != nil {
		return err
	}

	// 2. Handle Cache (Invalidate old, new will be cached on next GetSession or we can fetch it now)
	if s.Redis != nil {
		_ = s.Redis.Del(ctx, s.sessionKey(oldID)).Err()

		// Fetch and cache the new session
		sess, err := s.Store.GetSession(ctx, newID)
		if err == nil && sess != nil {
			data, _ := json.Marshal(sess)
			ttl := time.Until(sess.ExpiresAt)
			_ = s.Redis.Set(ctx, s.sessionKey(newID), data, ttl).Err()
		}
	}

	return nil
}
