package auth

import "github.com/mumusds/qiao/internal/store"

// Migration 是网站登录、邮件队列与操作记录的表（网关库第 4 版，接在 internal/gateway/sync 的迁移之后）。
//
// 库里不保存任何明文验证码、动态码种子、恢复码或会话令牌：
// 验证码与恢复码只存带密钥摘要，种子与待投递邮件加密保存，会话只存令牌的摘要。
var Migration = store.Migration{Version: 4, SQL: `
-- 管理账号白名单。totp_state：0 未开启；1 已生成种子、待首个动态码确认；2 已启用。
create table accounts(
  id             integer primary key autoincrement,
  email          text not null unique,
  role           text not null,
  disabled       integer not null default 0,
  totp_state     integer not null default 0,
  totp_seed      blob,
  totp_last_step integer not null default 0,
  created_at     integer not null,
  updated_at     integer not null
) strict;
-- 邮件验证码挑战。account_id = 0 是给未知、停用或被限流的邮箱建的占位行：它永远验证不过，
-- 但让对外行为与真实账号一致。browser 是发起浏览器的预会话标识的摘要。
create table login_challenges(
  id            text primary key,
  account_id    integer not null,
  purpose       text not null,
  browser       blob not null,
  email_mac     blob not null,
  code_mac      blob not null,
  expires_at    integer not null,
  attempts_left integer not null,
  sends         integer not null default 1,
  last_sent_at  integer not null,
  consumed      integer not null default 0,
  created_at    integer not null
) strict;
create index login_challenges_browser on login_challenges(browser, purpose);
-- 网站会话。id 是令牌的 SHA-256。stage：totp = 邮件码已过、动态码待验的受限临时凭据；full = 管理会话。
create table web_sessions(
  id            blob primary key,
  account_id    integer not null,
  stage         text not null,
  csrf          text not null,
  created_at    integer not null,
  last_seen_at  integer not null,
  max_until     integer not null,
  attempts_left integer not null default 5
) strict;
create index web_sessions_account on web_sessions(account_id);
create table recovery_codes(
  account_id integer not null,
  code_mac   blob not null,
  used_at    integer not null default 0,
  primary key(account_id, code_mac)
) strict;
-- 安装时生成的独立恢复凭据（邮箱与 TOTP 均失去时用，WEB-03）。只存验证值。
create table recovery_credential(
  id         integer primary key check(id = 1),
  mac        blob not null,
  created_at integer not null
) strict;
-- 待投递邮件的短时加密队列（internal/gateway/mail）。
create table mail_queue(
  id         integer primary key autoincrement,
  sealed     blob not null,
  expires_at integer not null,
  next_at    integer not null,
  attempts   integer not null default 0,
  created_at integer not null
) strict;
create table mail_status(
  id            integer primary key check(id = 1),
  last_ok_at    integer not null default 0,
  last_error_at integer not null default 0,
  last_class    text not null default '',
  last_error    text not null default ''
) strict;
-- 网站操作记录：登录、越权被拒、账号与策略草稿的变更。不含验证码、动态码或会话令牌。
create table web_ops(
  id     integer primary key autoincrement,
  at     integer not null,
  actor  text not null,
  role   text not null default '',
  action text not null,
  object text not null default '',
  result text not null,
  detail text not null default '',
  source text not null default ''
) strict;
`}
