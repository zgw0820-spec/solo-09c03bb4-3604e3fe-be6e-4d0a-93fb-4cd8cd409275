#!/usr/bin/env bash
# =============================================================================
# RPKI Cut-over Guard —— 新版采集器 BGP UPDATE 整包接口演示
#
# 演示主线（建议对全新启动的实例运行）：
#   1) 同一采集器的两个邻居各自通告同一前缀（不同/相同起源），查路由来源
#   2) 两个邻居中只有一个“改报起源”：旧起源路由仍由另一邻居维持，
#      新起源路由出现，来源各自可查
#   3) 同一包内既撤回又通告同一前缀 -> 按通告处理
#   4) 一个邻居撤回：只摘自己的来源；最后一个来源撤回后路由才消失
#   5) 旧单条通告接口与整包接口并存，各算各的来源、互不串扰
#   6) 整包校验失败（IPv6/空包/缺采集器）-> 422，在线表不变
#
# 用法：
#   bash scripts/demo_updates.sh [BASE_URL]
# =============================================================================
set -u

BASE_URL="${1:-${BASE_URL:-http://127.0.0.1:8000}}"
LAST_JSON=""
LAST_CODE=""

curl -fsS --retry 30 --retry-connrefused --retry-delay 1 \
  "$BASE_URL/healthz" -o /dev/null || {
    echo "service not reachable at $BASE_URL" >&2
    exit 1
  }

call() {
  local method="$1" path="$2" body="${3:-}"
  echo
  echo "----------------------------------------------------------------------"
  echo ">>> $method $path"
  if [[ -n "$body" ]]; then
    echo "    request body:"
    echo "$body" | jq . 2>/dev/null | sed 's/^/      /' || echo "      $body"
  fi
  local tmp
  tmp="$(mktemp)"
  if [[ -n "$body" ]]; then
    LAST_CODE=$(curl -sS -o "$tmp" -w '%{http_code}' \
      -X "$method" -H 'Content-Type: application/json' \
      -d "$body" "$BASE_URL$path")
  else
    LAST_CODE=$(curl -sS -o "$tmp" -w '%{http_code}' \
      -X "$method" "$BASE_URL$path")
  fi
  LAST_JSON="$(cat "$tmp")"
  rm -f "$tmp"
  echo "<<< HTTP $LAST_CODE"
  echo "$LAST_JSON" | jq . 2>/dev/null | sed 's/^/  /' || echo "$LAST_JSON"
}

banner() {
  echo
  echo "======================================================================"
  echo " $1"
  echo "======================================================================"
}

banner "0. 健康检查（初始无路由）"
call GET /healthz

banner "1. 两个邻居分别通告 192.0.2.0/24，起源都是 AS65001（来源聚合为一条路由）"
call POST /api/bgp/updates '{
  "collector": "collector-a",
  "peer": "198.51.100.1",
  "origin_asn": 65001,
  "announced_prefixes": ["192.0.2.0/24"]
}'
call POST /api/bgp/updates '{
  "collector": "collector-a",
  "peer": "198.51.100.2",
  "origin_asn": 65001,
  "announced_prefixes": ["192.0.2.0/24"]
}'

banner "2. 值班员查表：一条 (前缀,起源) 路由，sources 列出两个邻居来源"
call GET /api/routes

banner "3. 只有邻居 .1 改报起源为 AS65099（邻居 .2 仍通告 AS65001）"
call POST /api/bgp/updates '{
  "collector": "collector-a",
  "peer": "198.51.100.1",
  "origin_asn": 65099,
  "announced_prefixes": ["192.0.2.0/24"]
}'

banner "4. 再次查表：65001 路由仍在（来源剩 .2），65099 路由出现（来源 .1）"
call GET /api/routes

banner "5. 同一包内对 203.0.113.0/24 又撤回又通告 -> 按通告处理，只产生通告动作"
call POST /api/bgp/updates '{
  "collector": "collector-a",
  "peer": "198.51.100.1",
  "origin_asn": 65003,
  "withdrawn_prefixes": ["203.0.113.0/24"],
  "announced_prefixes": ["203.0.113.0/24"]
}'

banner "6. 邻居 .2 撤回 192.0.2.0/24：65001 路由失去最后来源后被移除"
call POST /api/bgp/updates '{
  "collector": "collector-a",
  "peer": "198.51.100.2",
  "origin_asn": 65001,
  "withdrawn_prefixes": ["192.0.2.0/24"]
}'
call GET /api/routes

banner "7. 旧单条接口仍可用：一次通告单独算一个 legacy 来源"
call POST /api/bgp/announcements '{
  "prefix": "192.0.2.0/24",
  "origin_asn": 65099,
  "collector": "legacy-feed",
  "peer": "old-peer"
}'
call GET /api/routes

banner "8. 整包接口的撤回不影响 legacy 来源；旧撤回接口也不碰 peer 来源"
call POST /api/bgp/updates '{
  "collector": "collector-a",
  "peer": "198.51.100.1",
  "origin_asn": 65099,
  "withdrawn_prefixes": ["192.0.2.0/24"]
}'
call GET /api/routes
call POST /api/bgp/withdrawals '{
  "prefix": "192.0.2.0/24",
  "origin_asn": 65099
}'
call GET /api/routes

banner "9. 整包错误拒收（在线表不变）：IPv6、空包、缺 collector"
call POST /api/bgp/updates '{
  "collector": "collector-a",
  "peer": "198.51.100.1",
  "origin_asn": 65001,
  "announced_prefixes": ["2001:db8::/32"]
}'
call POST /api/bgp/updates '{
  "collector": "collector-a",
  "peer": "198.51.100.1",
  "origin_asn": 65001
}'
call POST /api/bgp/updates '{
  "peer": "198.51.100.1",
  "origin_asn": 65001,
  "announced_prefixes": ["192.0.2.0/24"]
}'
call GET /healthz

echo
echo "======================================================================"
echo " UPDATE 接口演示完成。Swagger UI: $BASE_URL/docs"
echo "======================================================================"
