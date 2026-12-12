package grants

import "testing"

// clientSchemaBaseline 是首个正式版本 v1.0.0 的客户端授权库模式版本。
// 这之后的每一次迁移都必须声明为只增不改（store.Migration.Additive）：上一版程序仍能打开迁移后的库，
// 升级后回退时不必换回快照，快照之后的本地拒绝与证明高水位都不丢（ADR 0028“限度”；T13）。
//
// 确实做不到只增不改时：抬高这个基线，并在 ADR 0028 写明从哪个版本回退要换回快照、会丢什么。
// 那是放弃一项保证，须先问项目负责人。
const clientSchemaBaseline = 6

func TestClientMigrationsAdditiveAfterBaseline(t *testing.T) {
	if len(Migrations) < clientSchemaBaseline {
		t.Fatalf("迁移只有 %d 次，少于基线 %d", len(Migrations), clientSchemaBaseline)
	}
	for _, m := range Migrations {
		if m.Version > clientSchemaBaseline && !m.Additive {
			t.Errorf("迁移 %d 没有声明为只增不改：基线（v1.0.0，第 %d 版）之后的客户端迁移须让上一版程序仍能打开", m.Version, clientSchemaBaseline)
		}
	}
}
