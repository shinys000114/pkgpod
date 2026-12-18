<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<script setup lang="ts">
import { computed, ref, onMounted } from 'vue';
import { useI18n } from 'vue-i18n';
import { Bot, ShieldCheck, RefreshCw, Search } from '@lucide/vue';
type Agent = {
  id: string;
  owner: string;
  expires_at: number;
  last_used?: number;
  policy: {
    name: string;
    audience: string;
    team?: string;
    repos: string[];
    tools: string[];
    requests_per_minute: number;
    mcp_utc_hours?: number[];
    mcp_concurrency?: number;
  };
};
type Plan = {
  plan_id: string;
  requester: string;
  expires_at: number;
  preview: {
    summary: string;
    digest: string;
    input: { target: string; action: string; base: number; subject: string; request_id: string };
  };
};
type Event = { at: number; event: string; operation: string };
const props = defineProps<{
  admin?: boolean;
  request: (path: string, body?: unknown, method?: string) => Promise<unknown>;
  explain: (err: unknown) => string;
}>();
const { locale } = useI18n();
const t = (en: string, ko: string) => (locale.value === 'ko' ? ko : en);
const date = (unix?: number) =>
  unix ? new Date(unix * 1000).toLocaleString(locale.value) : t('No activity', '활동 없음');
const clients = ['Codex', 'Claude Code', 'Claude Desktop', 'Cursor', 'VS Code', 'Gemini CLI', 'Generic'];
const client = ref('Codex');
const config = computed(() => {
  const args = ['--server', location.origin + '/', 'mcp', '--stdio'];
  const runner = { command: 'pkgpod', args };
  if (client.value === 'Codex')
    return (
      '[mcp_servers.pkgpod]\ncommand = "pkgpod"\nargs = ' +
      JSON.stringify(args) +
      '\nenv_vars = ["PKGPOD_TOKEN", "HTTPS_PROXY", "NO_PROXY", "SSL_CERT_FILE"]'
    );
  return JSON.stringify(
    client.value === 'Generic'
      ? runner
      : client.value === 'VS Code'
        ? {
            servers: {
              pkgpod: { type: 'stdio', ...runner, env: { PKGPOD_TOKEN: '${env:PKGPOD_TOKEN}' } },
            },
          }
        : { mcpServers: { pkgpod: runner } },
    null,
    2,
  );
});
const originUrl = location.origin;
const doctor = 'pkgpod --server ' + location.origin + ' mcp doctor';
async function copyConfig() {
  try {
    await navigator.clipboard.writeText(config.value);
    message.value = t('Copied', '복사했습니다.');
  } catch {
    error.value = t('Select and copy the configuration below.', '아래 설정을 선택해서 복사하세요.');
  }
}
const remote = ref('');
async function discover() {
  remote.value = '';
  try {
    const response = await fetch('/.well-known/oauth-protected-resource/mcp', {
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'error',
      signal: AbortSignal.timeout(10000),
    });
    if (!response.ok) throw new Error();
    const data = await response.json();
    if (
      data.resource !== location.origin + '/mcp' ||
      !data.scopes_supported?.includes('mcp:read') ||
      !data.authorization_servers?.length ||
      !data.bearer_methods_supported?.includes('header')
    )
      throw new Error();
    remote.value =
      t(
        'Discovery only. Sign in through your MCP client.',
        '검색 성공. MCP 클라이언트에서 로그인하세요.',
      ) +
      ' ' +
      data.resource +
      ' · ' +
      data.authorization_servers.join(', ');
  } catch {
    remote.value = t(
      'Check the management origin and OAuth configuration, or use stdio.',
      '관리 주소와 OAuth 설정을 확인하거나 stdio를 사용하세요.',
    );
  }
}
const code = ref(''),
  repo = ref('');
function pair(approve: boolean) {
  return run(async () => {
    const response = await fetch('/api/v1/delegations/device', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ repo: repo.value, code: code.value.toUpperCase(), approve }),
      redirect: 'error',
    });
    if (!response.ok)
      throw new Error(
        t(
          'Check the repository, code, browser login and expiry.',
          '저장소와 코드, 브라우저 로그인 및 만료 여부를 확인하세요.',
        ),
      );
    code.value = '';
    message.value = approve
      ? t('Device approved for one hour', '기기를 1시간 동안 승인했습니다.')
      : t('Device declined', '기기를 거절했습니다.');
    await refresh();
  });
}
const agents = ref<Agent[]>([]),
  plans = ref<Plan[]>([]),
  query = ref(''),
  busy = ref(false),
  error = ref(''),
  message = ref('');
const events = ref<Record<string, Event[]>>({});
const shown = computed(() =>
  agents.value.filter((a) =>
    [a.policy.name, a.owner, ...a.policy.repos]
      .join(' ')
      .toLowerCase()
      .includes(query.value.trim().toLowerCase()),
  ),
);
async function run(work: () => Promise<void>) {
  if (busy.value) return;
  busy.value = true;
  error.value = '';
  message.value = '';
  try {
    await work();
  } catch (e) {
    error.value = props.explain(e);
  } finally {
    busy.value = false;
  }
}
async function refresh() {
  const [all, waiting] = await Promise.all([
    props.request('/delegations'),
    props.admin ? props.request('/operations/plans') : [],
  ]);
  agents.value = (all as Agent[]).filter((a) => a.policy.audience === 'mcp');
  plans.value = waiting as Plan[];
  events.value = {};
}
function history(id: string) {
  return run(async () => {
    events.value[id] = (await props.request(
      '/delegations/' + encodeURIComponent(id) + '/history',
    )) as Event[];
  });
}
function retire(agent: Agent) {
  if (
    !window.confirm(
      t('Revoke this token immediately?', '이 토큰을 즉시 폐기할까요?') + ' ' + agent.policy.name,
    )
  )
    return;
  return run(async () => {
    await props.request('/delegations/' + encodeURIComponent(agent.id), undefined, 'DELETE');
    message.value = t('Token revoked', '토큰을 폐기했습니다.');
    await refresh();
  });
}
function decide(plan: Plan, action: 'apply' | 'reject') {
  const verb =
    action === 'apply' ? t('Approve and apply', '승인 후 적용') : t('Reject permanently', '최종 거절');
  if (!window.confirm([verb + '?', plan.preview.summary, plan.plan_id].join('\n'))) return;
  return run(async () => {
    await props.request('/operations/plans/' + encodeURIComponent(plan.plan_id) + '/' + action, null);
    message.value = verb + ' · ' + plan.preview.input.target;
    await refresh();
  });
}
onMounted(() => run(refresh));
</script>
<template>
  <section class="stack agent-center" :aria-busy="busy">
    <div class="row wrap">
      <h2><Bot :size="19" /> {{ t('MCP agents', 'MCP 에이전트') }}</h2>
      <button :disabled="busy" @click="run(refresh)">
        <RefreshCw :size="15" /> {{ t('Refresh', '새로고침') }}
      </button>
      <a class="btn primary" href="#/@/tokens">{{ t('Manage tokens', '토큰 관리') }}</a>
    </div>
    <p role="alert" class="error" v-if="error">{{ error }}</p>
    <p role="status" v-if="message">{{ message }}</p>
    <p>
      {{
        t(
          'These are your visible delegations. Last use records a request and does not imply a live connection.',
          '조회 권한이 있는 위임 토큰입니다. 마지막 사용 시각은 요청 기록이며 현재 접속 여부와 다를 수 있습니다.',
        )
      }}
    </p>
    <details class="card stack">
      <summary>{{ t('Pair a device', '기기 연결') }}</summary>
      <code>pkgpod --server {{ originUrl }} mcp --stdio --device-repo REPO</code>
      <p>
        {{
          t(
            'Only approve a code you generated on your own device in the last five minutes. It grants read access to repository metadata, file paths and history for one hour. Never enter a code sent by someone else.',
            '본인 기기에서 5분 이내에 직접 생성한 코드만 승인하세요. 저장소 메타데이터와 파일 경로, 이력을 1시간 동안 읽을 수 있습니다. 다른 사람이 보낸 코드는 입력하지 마세요.',
          )
        }}
      </p>
      <label>{{ t('Repository', '저장소') }} <input v-model.trim="repo" autocomplete="off" /></label
      ><label
        >{{ t('Device code', '기기 코드') }}
        <input v-model.trim="code" maxlength="12" autocomplete="off"
      /></label>
      <div class="row wrap">
        <button :disabled="busy || !repo || code.length !== 12" @click="pair(false)">
          {{ t('Decline', '거절') }}</button><button
          :disabled="busy || !repo || code.length !== 12"
          @click="pair(true)"
        >
          {{ t('Allow read access for 1 hour', '1시간 읽기 허용') }}
        </button>
      </div>
    </details>
    <details class="card stack">
      <summary>{{ t('Connect a client', '클라이언트 연결') }}</summary>
      <p>
        {{
          t(
            'Install pkgpod CLI and set PKGPOD_TOKEN in the client environment. Pass through any required proxy and certificate settings.',
            'pkgpod CLI를 설치하고 클라이언트 환경에 PKGPOD_TOKEN을 설정하세요. 필요한 프록시와 인증서 설정도 전달하세요.',
          )
        }}
      </p>
      <div class="row wrap">
        <select v-model="client" aria-label="MCP client">
          <option v-for="name in clients" :key="name">{{ name }}</option></select
        ><button @click="copyConfig">{{ t('Copy configuration', '설정 복사') }}</button>
      </div>
      <button @click="discover">{{ t('Check remote OAuth discovery', '원격 OAuth 검색 검사') }}</button>
      <p role="status">{{ remote }}</p>
      <pre>{{ config }}</pre>
      <p>{{ t('Test in the same environment', '같은 환경에서 연결 검사') }}</p>
      <code>{{ doctor }}</code>
    </details>
    <label class="row"
      ><Search :size="16" /><input
        v-model="query"
        type="search"
        :aria-label="t('Filter agents', '에이전트 필터')"
        :placeholder="t('Agent, owner or repository', '에이전트, 소유자 또는 저장소')"
    /></label>
    <div v-if="!busy && !shown.length && !error" class="card">
      {{
        agents.length
          ? t('No matches', '검색 결과가 없습니다.')
          : t(
              'Create an MCP token in Manage tokens. Start with Observer.',
              '토큰 관리에서 MCP 토큰을 만드세요. 처음에는 관찰자 권한을 권장합니다.',
            )
      }}
    </div>
    <article v-for="a in shown" :key="a.id" class="card stack">
      <div class="row wrap">
        <strong>{{ a.policy.name }}</strong><span
          >{{ a.owner }} {{ a.policy.team ? '· ' + a.policy.team : '' }}</span
        ><button :disabled="busy" @click="history(a.id)">{{ t('Recent activity', '최근 활동') }}</button
        ><button class="danger" :disabled="busy" @click="retire(a)">{{ t('Revoke', '폐기') }}</button>
      </div>
      <div>{{ a.policy.repos.join(', ') }}</div>
      <small
        >{{ t('Last used', '마지막 사용') }} {{ date(a.last_used) }} · {{ t('Expires', '만료') }}
        {{ date(a.expires_at) }}</small
      >
      <details>
        <summary>{{ t('Tools & limits', '도구 및 한도') }} · {{ a.policy.tools.length }}</summary>
        <p>{{ a.policy.tools.join(' · ') }}</p>
        <p>
          {{ t('Calls/min', '분당 호출') }} {{ a.policy.requests_per_minute || '∞' }} ·
          {{ t('Concurrent calls', '동시 호출') }} {{ a.policy.mcp_concurrency ?? 32 }} · UTC
          {{ a.policy.mcp_utc_hours?.join(', ') || t('All hours', '모든 시간') }}
        </p>
      </details>
      <div v-if="events[a.id]">
        <strong
          >{{ t('Tool requests in recent events', '최근 기록 내 도구 요청') }}
          {{ events[a.id].filter((e) => e.event === 'tool').length }}</strong
        >
        <div v-for="(e, i) in events[a.id].slice(0, 12)" :key="i">
          <small>{{ date(e.at) }} · {{ e.event }} · {{ e.operation }}</small>
        </div>
      </div>
    </article>
    <template v-if="admin"
      ><h2>
        <ShieldCheck :size="19" /> {{ t('Pending administrative plans', '검토 대기 중인 관리 계획') }} ·
        {{ plans.length }}
      </h2>
      <p v-if="!busy && !plans.length && !error">
        {{ t('No pending administrative plans.', '검토할 관리 계획이 없습니다.') }}
      </p>
      <article v-for="plan in plans" :key="plan.plan_id" class="card stack">
        <div class="row wrap">
          <strong>{{ plan.preview.input.target }}</strong><code>{{ plan.preview.input.action }}</code>
        </div>
        <p>{{ plan.preview.summary }}</p>
        <small>{{ plan.requester }} · {{ t('Expires', '만료') }} {{ date(plan.expires_at) }}</small>
        <details>
          <summary>{{ t('Review inputs', '요청 내용 확인') }}</summary>
          <pre>{{ JSON.stringify(plan.preview.input, null, 2) }}</pre>
          <code>{{ plan.plan_id }}</code>
        </details>
        <div class="row wrap">
          <button :disabled="busy" @click="decide(plan, 'reject')">
            {{ t('Reject', '거절') }}</button><button :disabled="busy" @click="decide(plan, 'apply')">
            {{ t('Approve and apply', '승인 후 적용') }}
          </button>
        </div>
      </article>
    </template>
  </section>
</template>
<style scoped>
.agent-center {
  overflow-wrap: anywhere;
  max-width: 100%;
}
.agent-center h2 {
  display: flex;
  align-items: center;
  gap: 0.55rem;
  font-size: 1.1rem;
  margin: 0.5rem auto 0.5rem 0;
}
.agent-center input {
  width: min(100%, 28rem);
}
.agent-center pre {
  white-space: pre-wrap;
}
.agent-center strong {
  margin-right: auto;
}
.agent-center summary {
  cursor: pointer;
}
</style>
