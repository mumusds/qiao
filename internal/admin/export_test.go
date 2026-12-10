package admin

import "github.com/mumusds/qiao/internal/store"

// SignerDB 让测试注入存储故障。
func SignerDB(s *Signer) *store.DB { return s.db }
