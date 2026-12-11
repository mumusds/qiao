package sync

import "context"

// PublishedRaw 给测试读网关当前用于发现过滤与网站的全量策略原文（端点不再收到它，ADR 0026）。
func (s *Service) PublishedRaw(ctx context.Context) []byte {
	raw, _, _ := s.published(ctx)
	return raw
}
