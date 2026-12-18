// SPDX-License-Identifier: AGPL-3.0-only
import { panels } from './fields';
import { labelMap, localized, tr } from './language';
import { accountUrl, select, editor, alertBox, check, who } from './identity';
import {
  div,
  small,
  badge,
  bytes,
  link,
  field,
  api,
  sharedRead,
  query,
  explain,
  copy,
  mono,
  when,
  modal,
  dialog,
  notice,
  navigate,
  btn,
  busy,
  snapshotUrl,
  title,
  route,
  search,
  noMatches,
} from './app';
import { el } from './fields';
import { syncRoute, sourceModes, sourceState, sourceInterval, sourcesUrl } from './sources';
import { formats, distributionRoute } from './distribution';

const opsTabs = labelMap(() => ({
  doctor: localized('Diagnostics', '진단'),
  permissions: localized('Effective access', '실효 권한'),
  events: localized('Events', '이벤트'),
  overview: tr(' Overview'),
  storage: tr('Storage'),
  sync: tr('Sync'),
  queue: tr('Job queue'),
  deliveries: tr('Webhooks'),
  startup: tr('Startup settings'),
  audit: tr('Audit log'),
  alerts: tr('Alerts'),
}));
const opsUrl = (tab) => accountUrl('operations') + (tab === 'overview' ? '' : '/' + tab);
const opsStat = (name, value) => div('row wrap spread', small(name), el('strong', {}, value));
const opsState = (online) => (online ? badge(tr('Connected'), 'edit') : badge(tr('Unknown'), 'delete'));
const opsHeading = (name, extra) => div('row wrap spread', el('h3', {}, name), extra);
function cacheRate(cache) {
  if (!cache) return tr('Not configured');
  const reads = cache.hits + cache.misses;
  return reads ? ((100 * cache.hits) / reads).toFixed(1) + '%' : tr('No samples');
}

function opsStorage({ volumes, cache }) {
  const disks = volumes.map((v, i) =>
    div(
      'card',
      opsHeading(
        tr('Volume ') + i,
        v.online
          ? opsState(true)
          : badge(v.attached ? tr('Unavailable') : tr('Connection unknown'), 'delete'),
      ),
      small(
        (i ? tr('Additional storage') : tr('Primary storage and upload staging')) +
          tr(' · File system ') +
          v.filesystem_index,
      ),
      v.reserve_blocked && badge(tr('Free space below minimum at last check'), 'delete'),
      v.online
        ? [
            opsStat(tr('Write capacity'), bytes(v.usable_bytes)),
            v.total_bytes > 0 &&
              el('meter', {
                'aria-label': tr('Writable share of total capacity'),
                min: 0,
                max: v.total_bytes,
                value: v.usable_bytes,
              }),
            opsStat(tr('Total capacity'), bytes(v.total_bytes)),
            opsStat(tr('Available'), bytes(v.available_bytes)),
            opsStat(tr('Minimum free space'), bytes(v.reserve_bytes)),
            opsStat(
              tr('Reserved for writes'),
              v.reserve_bytes ? bytes(v.in_flight_bytes) : tr('Tracking off'),
            ),
          ]
        : small(
            v.attached
              ? tr('Device connected. Capacity unavailable.')
              : tr('Connection and capacity unknown. Check the server mount.'),
          ),
    ),
  );
  const distinct = new Set(volumes.map((v) => v.filesystem_index));
  return div(
    'stack',
    div(
      'row spread wrap',
      el('h2', {}, tr('Primary storage volumes')),
      link(opsTabs.doctor, opsUrl('doctor'), 'btn'),
    ),
    div(
      'box',
      opsStat(
        localized('Volumes online', '온라인 볼륨'),
        volumes.filter((v) => v.online).length + ' / ' + volumes.length,
      ),
      opsStat(localized('File systems', '파일시스템'), distinct.size),
      volumes.some((v) => v.reserve_blocked || !v.online || !v.usable_bytes) &&
        small(
          localized(
            'Review mount availability and reserved space before scheduling writes.',
            '쓰기 작업을 예약하기 전에 마운트와 예약 공간을 확인하세요.',
          ),
        ),
    ),
    small(
      tr(
        'Volumes with the same file system ID share space. Write capacity subtracts minimum free space and reservations from available space.',
      ),
    ),
    div('cards', disks),
    usagePanel(),
    opsMovement(volumes),
    div(
      'card',
      opsHeading(tr('SSD read cache'), cache ? opsState(cache.online) : badge(tr('Not configured'))),
      small(tr('Temporary copies managed separately. Originals remain readable without the cache.')),
      cache &&
        div(
          'cards',
          opsStat(tr('Capacity limit'), bytes(cache.limit_bytes)),
          opsStat(tr('Hit rate'), cacheRate(cache)),
          opsStat(tr('Hits'), cache.hits),
          opsStat(tr('Misses'), cache.misses),
          opsStat(tr('Cache error fallbacks'), cache.fallbacks),
        ),
      cache &&
        small(
          tr(
            'Counts initial lookups of eligible objects since startup. Fallbacks may also count as misses.',
          ),
        ),
    ),
  );
}

function opsMovement(volumes) {
  const title = opsHeading(tr('Preview move or copy'), badge(tr('Read only')));
  if (volumes.length < 2)
    return div(
      'card',
      title,
      small(tr('Requires at least two storage volumes. Excludes SSD read cache.')),
    );
  const choices = volumes.map((v, i) => [
    String(i),
    tr('Volume ') + i + tr(' · File system ') + v.filesystem_index,
  ]);
  const mode = select(tr('Operation'), [
    ['replicate', tr('Copy')],
    ['move', tr('Move')],
  ]);
  const from = select(tr('Source volume'), choices);
  const to = select(tr('Destination volume'), choices);
  to.value = '1';
  const hash = el('input', {
    placeholder: tr('Leave blank for entire source volume'),
    maxlength: 64,
    spellcheck: 'false',
  });
  const result = el('div', { class: 'stack', 'aria-live': 'polite' });
  const submit = el('button', { type: 'submit' }, tr('Estimate'));
  const form = el(
    'form',
    { class: 'stack' },
    div(
      'cards',
      field(tr('Operation'), mode),
      field(tr('Source volume'), from),
      field(tr('Destination volume'), to),
    ),
    field(tr('Single SHA-256 (optional)'), hash),
    submit,
  );
  form.props.onInput = () => result.set();
  form.props.onSubmit = async (event) => {
    event.preventDefault();
    const params = { mode: mode.value, from: from.value, to: to.value };
    const digest = hash.value.trim().toLowerCase();
    if (from.value === to.value) {
      result.text = tr('Choose a different destination volume.');
      return;
    }
    if (digest && !/^[0-9a-f]{64}$/.test(digest)) {
      result.text = tr('Use 64 hexadecimal digits for SHA-256.');
      return;
    }
    if (digest) params.sha256 = digest;
    const controls = [mode, from, to, hash, submit];
    controls.forEach((control) => {
      control.props.disabled = true;
    });
    result.text = tr('Checking file sizes and copy locations.');
    try {
      const data = await api('/diagnostics/placement' + query(params));
      result.set(opsMovementResult(data, volumes.length));
    } catch (err) {
      result.text =
        err.code === 'placement_busy'
          ? tr('Another preview is running. Try again shortly.')
          : err.code === 'placement_unavailable'
            ? tr('Check connections, copy sizes and drain policy.')
            : err.status === 400
              ? tr(
                  'Check volume IDs and object counts. For large plans specify one SHA-256 or use the local CLI.',
                )
              : explain(err);
    } finally {
      controls.forEach((control) => {
        control.props.disabled = false;
      });
    }
  };
  return div(
    'card stack',
    title,
    small(
      tr(
        'Counts objects once per digest on the source volume. May include temporary uploads. Excludes SSD cache.',
      ),
    ),
    small(
      tr('Inspects up to 10,000 objects and 50,000 locations. No data movement or space reservation.'),
    ),
    form,
    result,
  );
}

function opsMovementResult(data, count) {
  const p = data.selection;
  const move = p.mode === 'move';
  const planned = data.objects + data.already_present;
  const roots = Array.from({ length: count - 1 }, (_, i) => ' --volume "$volume' + (i + 1) + '"').join(
    '',
  );
  const command =
    'pkgpod storage ' +
    p.mode +
    ' --data-dir "$data"' +
    roots +
    ' --from ' +
    p.from +
    ' --to ' +
    p.to +
    (p.sha256 ? ' --sha256 ' + p.sha256 : ' --all') +
    ' --reserve-bytes ' +
    p.reserve_bytes +
    ' --plan';
  return div(
    'stack',
    opsHeading(
      tr('Volume ') + p.from + tr(' → Volume ') + p.to + ' · ' + (move ? tr('Move') : tr('Copy')),
    ),
    div(
      'cards',
      opsStat(tr('Objects to transfer'), data.objects + localized('', '개')),
      opsStat(tr('Estimated transfer'), bytes(data.bytes)),
      opsStat(tr('Already at destination'), data.already_present + localized('', '개')),
      opsStat(tr('Missing at source'), data.source_missing + localized('', '개')),
      opsStat(tr('Destination write capacity'), bytes(data.usable_bytes)),
      opsStat(tr('Minimum free space'), bytes(p.reserve_bytes)),
      opsStat(tr('Estimated shortfall'), bytes(data.shortfall_bytes)),
      opsStat(
        tr('Minimum copies per object after transfer'),
        planned ? data.minimum_roots_after + localized('', '개') : tr('No targets'),
      ),
      opsStat(
        tr('Minimum file systems retaining copies'),
        planned ? data.minimum_filesystems_after + localized('', '개') : tr('No targets'),
      ),
      opsStat(tr('Copy policy at risk'), data.below_policy + localized('', '개')),
    ),
    small(
      tr('Distinct file systems required per object ') +
        data.required_copies +
        tr('. Existing copies at both ends are kept.'),
    ),
    data.same_filesystem &&
      badge(
        tr('These volumes share space. Extra copies provide no independent failure protection.'),
        'delete',
      ),
    data.source_missing > 0 && badge(tr('Check the source and SHA-256.'), 'delete'),
    data.shortfall_bytes > 0 && badge(tr('Destination needs more space.'), 'delete'),
    data.below_policy > 0 && badge(tr('Choose another file system and review copy policy.'), 'delete'),
    small(
      move
        ? tr(
            'A move verifies each copy before removing its source. It leaves the volume connected and does not drain it.',
          )
        : tr('Copying preserves originals on the source.'),
    ),
    small(
      tr(
        'Concurrent writes, allocation units and digest checks affect estimates. Shortfall excludes space reclaimed during moves.',
      ),
    ),
    opsHeading(tr('Review verification plan on server'), copy(tr('Copy storage plan command'), command)),
    small(
      tr(
        'Set data to the server data path and volume1 onward to additional volumes in absolute path order. Keep all sources connected for CLI verification and separate approval.',
      ),
    ),
    mono(command),
  );
}

function opsScheduler(s) {
  if (!s) return null;
  const cap = (n) => (n ? n / 1048576 + tr(' MiB/s') : tr('No automatic limit'));
  return div(
    'card',
    opsHeading(
      tr('Sync throttling'),
      s.constrained
        ? badge(tr('New job limit'), 'delete')
        : badge(s.limit < 32 ? tr('Adjusting jobs') : tr('Normal')),
    ),
    small(
      tr(
        'Peak latency and average transfer rates sampled every five seconds. External workers decide independently.',
      ),
    ),
    div(
      'cards',
      opsStat(tr('Active requests'), s.requests),
      opsStat(tr('Transfers in progress'), s.transfers),
      opsStat(tr('Transfer rate'), bytes(s.bytes_per_second) + tr('/s')),
      opsStat(tr('Response headers'), s.header_ms + ' ms'),
      opsStat(tr('Storage operations'), s.storage_ms + ' ms'),
      opsStat(tr('DB write wait'), s.writer_wait_ms + ' ms'),
      opsStat(tr('Runnable jobs'), s.runnable),
      opsStat(tr('Longest wait'), s.oldest_seconds + tr(' s')),
      opsStat(tr('Automatic mirror cap'), cap(s.mirror_bps)),
      opsStat(tr('Automatic proxy cap'), cap(s.proxy_bps)),
      opsStat(tr(' Runs per pass'), s.limit),
      opsStat(tr('Consecutive overload samples'), s.busy_samples),
    ),
  );
}

function opsBandwidth(rules) {
  const kinds = {
    all: tr('All transfers'),
    download: tr('Downloads'),
    upload: tr('Uploads'),
    proxy: tr('Proxy inbound'),
    mirror: tr('Sync inbound'),
  };
  if (!rules?.length) return small(tr('No custom bandwidth rules.'));
  const cards = rules.map((r) => {
    const scope = [
      kinds[r.kind],
      r.repo && tr('Repository ') + r.repo,
      r.user && tr('Account ') + r.user,
      r.team && tr('Teams ') + r.team,
    ]
      .filter(Boolean)
      .join(' · ');
    const days = r.days.length
      ? r.days
          .map((d) =>
            localized(['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'][d - 1], '월화수목금토일'[d - 1]),
          )
          .join('·')
      : tr('Daily');
    const offset =
      (r.offset_minutes < 0 ? '−' : '+') +
      Math.floor(Math.abs(r.offset_minutes) / 60) +
      ':' +
      String(Math.abs(r.offset_minutes) % 60).padStart(2, '0');
    const range = r.start ? r.start + '–' + r.end : tr('All day');
    return div(
      'card',
      opsHeading(
        r.name,
        badge(r.active ? localized('Active', '적용 중') : tr(' Outside window'), r.active ? 'edit' : ''),
      ),
      small(scope),
      small(days + ' ' + range + ' · UTC' + offset),
      opsStat(tr('Shared limit'), bytes(r.bytes_per_second) + tr('/s')),
      opsStat(tr('Bytes processed'), bytes(r.bytes)),
      opsStat(tr('Total throttling delay'), r.wait_ms.toLocaleString() + ' ms'),
    );
  });
  return div(
    'stack',
    el('h3', {}, tr('Bandwidth')),
    small(
      tr(
        'Matching transfers share the limit. All overlapping rules apply. Delay accrues to the limiting rule. Totals start at server startup and exclude external workers.',
      ),
    ),
    div('cards', cards),
  );
}

function opsDeliveries(c) {
  return div(
    'card',
    opsHeading(
      tr('Webhook deliveries'),
      badge(c.webhook_configured ? tr('Subscribed') : tr('No subscriptions')),
    ),
    opsStat(tr('Queued'), c.webhook_pending),
    opsStat(tr('Held for review'), c.webhook_paused),
    opsStat(tr('Completed'), c.webhook_delivered),
    opsStat(tr('Final failure'), c.webhook_failed),
    opsStat(tr('Final response unknown'), c.webhook_unconfirmed),
    opsStat(tr('Recent attempt errors'), c.webhook_errors),
    small(
      tr(
        'Unconfirmed deliveries may have reached the recipient. Recent errors may also appear as pending or failed.',
      ),
    ),
  );
}

const deliveryStates = labelMap(() => ({
  pending: tr('Pending'),
  sending: tr(' Sending'),
  delivered: tr('Completed'),
  failed: tr('Failed'),
  paused: tr('On hold'),
}));
const deliveryKinds = labelMap(() => ({
  'alert.changed': tr('Alert changed'),
  'repository.version': tr('Version committed'),
  'job.completed': tr('Job completed'),
  'operation.completed': tr('Operations plan applied'),
  'channel.changed': tr('Channel changed'),
  'label.changed': tr('Label changed'),
  'reference.changed': tr('Reference changed'),
}));

async function showDelivery(id) {
  try {
    const url = '/webhooks/' + encodeURIComponent(id);
    const { delivery: d, history, payload } = await api(url);
    const details = [
      div('row wrap', mono(id), copy(tr('Copy delivery ID'), id), badge(deliveryStates[d.state])),
      small(
        tr('Created ') +
          when(d.created_at) +
          (d.next_attempt && d.state === 'pending'
            ? tr(' · Next attempt ') + when(d.next_attempt)
            : d.delivered_at
              ? tr(' · Completed ') + when(d.delivered_at)
              : ''),
      ),
      el('details', {}, el('summary', {}, tr('Payload')), el('pre', {}, payload)),
      ...history.map((a) =>
        opsStat(
          a.attempt + tr(' attempts · ') + when(a.started_at),
          a.status ? 'HTTP ' + a.status : a.finished_at ? tr('No response') : tr('Outcome unknown'),
        ),
      ),
    ];
    if (d.state !== 'failed')
      return modal('operations-showDelivery', tr('Webhook delivery details'), div('stack', details));
    editor(
      'operations-showDelivery2',
      tr('Failed webhook delivery'),
      [
        ...details,
        small(
          tr('The recipient may have processed this delivery. Resend with the same ID and payload.'),
        ),
      ],
      tr('Resend'),
      () => api(url + '/retry', { expected_attempt: d.attempts }),
      () => {
        dialog.close();
        notice(tr('Resend scheduled.'));
        navigate();
      },
    );
  } catch (err) {
    notice(explain(err));
  }
}

async function deliveryList() {
  const list = div('panel');
  const more = btn(tr('Next events'), async () => {
    more.props.disabled = true;
    try {
      await load();
    } catch (err) {
      notice(explain(err));
    } finally {
      more.props.disabled = false;
    }
  });
  let after = 0;
  async function load() {
    const events = await api('/webhooks?limit=21&after=' + after);
    for (const event of events.slice(0, 20)) {
      list.add(
        div(
          'row wrap spread account-row',
          div(
            'flex',
            div(
              'row wrap',
              mono('#' + event.seq),
              deliveryKinds[event.event] || event.event,
              badge(deliveryStates[event.state], event.state === 'failed' ? 'delete' : ''),
            ),
            small(when(event.created_at) + tr(' · Attempts ') + event.attempts + localized('', '회')),
            div('', mono(event.delivery_id)),
          ),
          btn(tr('Delivery details'), () => showDelivery(event.delivery_id)),
        ),
      );
      after = event.seq;
    }
    more.props.hidden = events.length <= 20;
    if (!after) list.add(div('account-row', tr('No events recorded.')));
  }
  await load();
  return div(
    'stack',
    el('h2', {}, tr('Event history')),
    small(tr('Listed in recorded order. Refresh to update delivery results.')),
    list,
    more,
  );
}

function opsSource(s, now) {
  const { name, interval, mode } = s.input;
  const overdue = interval && now >= s.checked_at + interval;
  return div(
    'row wrap spread account-row',
    div(
      'flex',
      div(
        'row wrap',
        link(name, syncRoute(name)),
        badge(sourceModes[mode]),
        mono('v' + s.version),
        sourceState(s),
      ),
      small(tr('Last checked ') + when(s.checked_at) + ' · ' + sourceInterval(interval)),
    ),
    overdue ? badge(tr('Overdue ') + (now - s.checked_at - interval) + tr(' s'), 'delete') : null,
    link(tr('Sync details'), syncRoute(name), 'btn'),
    btn(localized('Queued', '큐에 등록'), () => queueEditor([s])),
  );
}

const queueUrl = (id) => opsUrl('queue') + '/' + id;
const queueStates = labelMap(() => ({
  waiting: tr('Pending approval'),
  queued: tr('Waiting to run'),
  running: localized('Running', '실행 중'),
  succeeded: tr('Completed'),
  failed: tr('Failed'),
  cancelled: tr('Canceled'),
  rejected: localized('Rejected', '반려됨'),
  skipped: tr(' Skipped'),
  interrupted: tr('Interrupted'),
}));
const queueConditions = labelMap(() => ({
  success: tr('On success'),
  failure: tr('On failure or rejection'),
  finished: tr('On completion'),
}));
const queuePin = () => tr('A local version change prevents execution. The upstream is read at runtime.');
const queueState = (state) =>
  badge(
    queueStates[state] || state,
    ['failed', 'rejected', 'skipped', 'interrupted'].includes(state)
      ? 'delete'
      : state === 'succeeded'
        ? 'edit'
        : '',
  );

function queueReason(job) {
  if (job.state === 'waiting') return tr('Another administrator must review.');
  if (job.state === 'skipped') return tr('A prerequisite was not met.');
  if (job.state === 'cancelled') return tr('Canceled before execution. No automatic restart.');
  if (job.reason === 'outside schedule window') return tr('Waiting for the scheduled window.');
  if (job.reason === 'worker interrupted')
    return tr('Previous attempt interrupted. Waiting for worker restart.');
  const waiting = /^waiting for job (\d+)$/.exec(job.reason);
  if (waiting) return tr('Prerequisite #') + waiting[1] + tr(' pending completion.');
  if (job.reason) return job.reason;
  return {
    queued: tr('Waiting for a worker.'),
    running: tr('Cannot cancel during processing.'),
    rejected: tr('Administrator rejected the request.'),
    succeeded: tr('Sync committed.'),
  }[job.state];
}

function queueEditor(sources, parent) {
  const repo = select(
    tr('Sync source'),
    sources.map((s) => [s.input.name, s.input.name + ' · v' + s.version]),
  );
  const source = () => sources[repo.selectedIndex];
  const pin = div('box');
  repo.props.onChange = () =>
    pin.set(
      opsHeading(tr('Pin base version'), mono(repo.value + ' · v' + source().version)),
      small(source().input.url),
      small(queuePin()),
    );
  repo.props.onChange();
  const priority = select(
    tr('Priority'),
    [0, 1, 2, 3, 4].map((p) => [
      p,
      'P' + p + [tr(' · Highest'), '', tr(' · Default'), '', tr(' · Lowest')][p],
    ]),
  );
  priority.value = '2';
  const approval = el('input', { type: 'checkbox' });
  const edges = new Map();
  const parents = div('stack');
  const pending = el('input', { type: 'number', min: 1, step: 1, placeholder: tr('Job ID') });
  const error = alertBox();
  function connect(job) {
    if (edges.has(job.id)) throw new Error(tr('Job already listed.'));
    if (edges.size >= 32) throw new Error(tr('Up to 32 prerequisites.'));
    const condition = select(
      tr('Job #') + job.id + tr(' Run condition'),
      Object.entries(queueConditions),
    );
    edges.set(job.id, condition);
    const node = div(
      'row wrap spread',
      div(
        '',
        mono('#' + job.id + ' · ' + job.input.repo),
        queueState(job.state),
        job.result_version !== null && small(tr('Committed v') + job.result_version),
      ),
      condition,
      btn(tr('Unlink'), () => {
        edges.delete(job.id);
        node.remove();
      }),
    );
    parents.add(node);
  }
  if (parent) connect(parent);
  const attach = btn(tr('Add prerequisite'), async () => {
    error.text = '';
    const id = pending.valueAsNumber;
    if (!Number.isSafeInteger(id) || id < 1) {
      error.text = tr('Enter an existing job number.');
      return pending.focus();
    }
    busy(true);
    try {
      connect(await api('/queue/' + id));
      pending.value = '';
    } catch (err) {
      error.text = explain(err);
    } finally {
      busy(false);
    }
  });
  const request = crypto.randomUUID();
  editor(
    'operations-connect',
    tr('Queue sync job'),
    [
      field(tr('Sync source'), repo),
      pin,
      field(tr('Priority'), priority),
      small(tr('Lower numbers run first. Priority increases every five minutes of waiting.')),
      check(tr('Require approval from another admin'), approval),
      el('h3', {}, tr('Prerequisites')),
      small(tr('All conditions must hold. Completion includes canceled and skipped jobs.')),
      div('row wrap', field(tr('Prerequisite job number'), pending), attach),
      error,
      parents,
      small(tr('Request ID · ') + request),
      small(tr('If no response arrives, submit the same input here to retrieve the same job.')),
    ],
    tr('Add to sync queue'),
    () => {
      if (pending.value) throw new Error(tr('Add the prerequisite or clear its number.'));
      return api('/queue', {
        repo: repo.value,
        version: source().version,
        request_id: request,
        priority: Number(priority.value),
        approval_required: approval.checked,
        after: Array.from(edges, ([id, condition]) => ({ id, on: condition.value })),
      });
    },
    (job) => {
      dialog.close();
      location.hash = queueUrl(job.id);
    },
  );
}

function queueDecision(job, action) {
  const [label, description] = {
    approve: [tr('Approve execution'), tr('The worker syncs once prerequisites are met. ') + queuePin()],
    reject: [
      tr('Reject job'),
      tr('Job will stop. Jobs waiting for failure, rejection or completion may proceed.'),
    ],
    cancel: [tr('Cancel job'), tr('No automatic restart. Jobs waiting for completion may proceed.')],
  }[action];
  editor(
    'operations-queueDecision',
    label,
    [
      mono('#' + job.id + ' · ' + job.input.repo + tr(' · Base v') + job.input.version),
      small(tr('Requester · ') + (job.owner || tr('System'))),
      small(description),
    ],
    label + tr(' Committed'),
    () => api('/queue/' + job.id + '/decision', { action }),
    () => {
      dialog.close();
      notice(label + tr(' Processing complete.'));
      navigate();
    },
  );
}

function queueDetail(session, job, sources) {
  const { input, id, state } = job;
  const current = sources.find((s) => s.input.name === input.repo);
  const actions = div('row wrap');
  if (state === 'waiting') {
    if (!session.dev && job.owner === session.name)
      actions.add(small(tr('Requesters cannot approve or reject their own jobs.')));
    else {
      if (current?.version === input.version)
        actions.add(btn(tr('Approve execution'), () => queueDecision(job, 'approve'), 'primary'));
      else actions.add(small(tr('Base version changed. Queue a new job.')));
      actions.add(btn(tr('Reject job'), () => queueDecision(job, 'reject'), 'danger'));
    }
  }
  if (['queued', 'waiting'].includes(state))
    actions.add(btn(tr('Cancel job'), () => queueDecision(job, 'cancel'), 'danger'));
  if (sources.length) actions.add(btn(tr('Add follow-up job'), () => queueEditor(sources, job)));
  const conditions = new Map(input.after.map((edge) => [edge.id, queueConditions[edge.on]]));
  return div(
    'stack',
    opsHeading(tr('Sync job #') + id, link(tr('Queue'), opsUrl('queue'))),
    div(
      'card',
      div(
        'row wrap',
        link(input.repo, syncRoute(input.repo)),
        queueState(state),
        badge('P' + input.priority),
      ),
      div(
        'row wrap',
        link(tr('Base v') + input.version, snapshotUrl(input.repo, input.version)),
        current && small(tr('Current v') + current.version),
        job.result_version !== null &&
          link(tr('Result v') + job.result_version, snapshotUrl(input.repo, job.result_version)),
      ),
      current && small(current.input.url),
      small(queuePin()),
      small(queueReason(job)),
      actions,
      jobTools(job),
      opsStat(
        tr('Requested by'),
        job.owner ||
          (input.request_id && !input.request_id.startsWith('!timer:')
            ? tr(' Development mode')
            : tr('Scheduled')),
      ),
      opsStat(
        tr('Reviewer'),
        job.reviewer || (input.approval_required ? tr('No record') : tr('No approval needed')),
      ),
      opsStat(tr('Created'), when(job.queued_at)),
      job.ended_at && opsStat(tr('Finished'), when(job.ended_at)),
      input.request_id &&
        div(
          'row wrap',
          small(tr('Request ID')),
          mono(input.request_id),
          copy(tr('Copy request ID'), input.request_id),
        ),
    ),
    el('h3', {}, tr('Prerequisites · ') + job.parents.length + localized('', '건')),
    job.parents.length
      ? div(
          'panel',
          job.parents.map((p) =>
            div(
              'row wrap account-row',
              link('#' + p.id + ' · ' + p.repo, queueUrl(p.id)),
              badge(conditions.get(p.id)),
              queueState(p.state),
              p.result_version !== null
                ? link(tr('Committed v') + p.result_version, snapshotUrl(p.repo, p.result_version))
                : small(tr('No committed result')),
            ),
          ),
        )
      : small(tr('No prerequisites.')),
    el('h3', {}, tr('Run history · ') + job.attempts.length + localized('', '회')),
    job.attempts.length
      ? div(
          'panel',
          job.attempts.map((a) =>
            div(
              'row wrap account-row',
              mono(a.generation + tr(' · #') + a.seq),
              queueState(a.state),
              small(when(a.started_at) + (a.ended_at ? ' → ' + when(a.ended_at) : '')),
            ),
          ),
        )
      : small(tr('No runs yet.')),
    small(
      tr(
        'Interrupted attempts may restart on the next worker pass. For a final failure, check the cause and submit a new job.',
      ),
    ),
  );
}

async function queueView(session, sources, scheduler) {
  // Keep the cursor in the fragment so refresh and Back preserve the page.
  const [key, start, count] = location.hash.split('/').slice(4);
  if (key && key !== 'after') {
    if (!/^[1-9]\d*$/.test(key) || !Number.isSafeInteger(Number(key)))
      throw new Error(tr('Check job number.'));
    return queueDetail(session, await api('/queue/' + key), sources);
  }
  const after = Number(start || 0);
  const limit = Number(count || 20);
  if (!Number.isSafeInteger(after) || after < 0 || ![5, 20, 50].includes(limit))
    throw new Error(tr('Check range.'));
  const jobs = await api('/queue' + query({ after, limit: limit + 1 }));
  const list = div(
    'panel',
    jobs
      .slice(0, limit)
      .map((job) =>
        div(
          'row spread wrap account-row',
          div(
            'flex',
            div(
              'row wrap',
              link('#' + job.id + ' · ' + job.input.repo, queueUrl(job.id)),
              queueState(job.state),
              badge('P' + job.input.priority),
            ),
            small(
              tr('Base v') +
                job.input.version +
                (job.result_version === null ? '' : tr(' → Result v') + job.result_version) +
                ' · ' +
                when(job.queued_at),
            ),
            small(queueReason(job)),
          ),
          link(tr('Details'), queueUrl(job.id), 'btn'),
        ),
      ),
  );
  if (!jobs.length) list.add(div('account-row', tr('No jobs to display.')));
  const cursor = el('input', { type: 'number', min: 0, step: 1, value: after, required: true });
  const size = select(
    tr('Page size'),
    [5, 20, 50].map((n) => [n, n + localized('', '건')]),
  );
  size.value = String(limit);
  function show(id) {
    if (!Number.isSafeInteger(id) || id < 0) return notice(tr('Check job number.'));
    const url = opsUrl('queue') + '/after/' + id + '/' + size.value;
    if (location.hash === url) navigate();
    else location.hash = url;
  }
  const form = el(
    'form',
    { class: 'row wrap' },
    field(tr('After job number'), cursor),
    field(tr('Page size'), size),
    el('button', {}, tr('Look up')),
  );
  form.props.onSubmit = (event) => {
    event.preventDefault();
    show(cursor.valueAsNumber);
  };
  const more = div(
    'row wrap',
    after > 0 && btn(tr('First page'), () => show(0)),
    jobs.length > limit && btn(tr('Next jobs'), () => show(jobs[limit - 1].id)),
  );
  return div(
    'stack',
    opsHeading(
      tr('Sync queue'),
      sources.length
        ? btn(tr('Queue sync job'), () => queueEditor(sources), 'primary')
        : link(tr('Upstream connection'), sourcesUrl + '/new'),
    ),
    small(
      tr(
        'Ordered by job number. Start times depend on prerequisites, scheduling and available workers.',
      ),
    ),
    form,
    list,
    more,
    opsScheduler(scheduler),
  );
}

function opsOverview(session, { volumes, cache, catalog: c, observed_at, scheduler }, sources) {
  const alerts = [];
  function alert(msg, tab) {
    alerts.push(
      div('row wrap spread account-row', msg, link(opsTabs[tab] + tr(' Details'), opsUrl(tab))),
    );
  }
  volumes.forEach((v, i) => {
    if (!v.online)
      alert(
        tr('Volume ') + i + (v.attached ? tr(' · Capacity unknown') : tr(' · Status unknown')),
        'storage',
      );
    else if (v.reserve_blocked || !v.usable_bytes)
      alert(tr('Volume ') + i + tr(' · No write capacity'), 'storage');
  });
  if (cache && !cache.online) alert(tr('Cache unavailable · Reading originals'), 'storage');
  for (const source of sources) {
    if (source.last_error) alerts.push(opsSource(source, observed_at));
  }
  if (c.due_sources) alert(tr('Sync overdue ') + c.due_sources + localized('', '건'), 'sync');
  if (c.webhook_failed || c.webhook_paused || c.webhook_unconfirmed)
    alert(
      tr('Webhook failures ') +
        c.webhook_failed +
        tr(' · Held ') +
        c.webhook_paused +
        tr(' · Unconfirmed ') +
        c.webhook_unconfirmed,
      'deliveries',
    );

  const widgets = {
    storage: [
      opsTabs.storage,
      opsStat(
        tr('Connected source volumes'),
        volumes.filter((v) => v.attached).length + ' / ' + volumes.length,
      ),
      opsStat(tr('Cache hit rate'), cacheRate(cache)),
      small(tr('Since startup')),
    ],
    sync: [
      opsTabs.sync,
      opsStat(tr('Automatic sync'), c.scheduled_sources + ' / ' + c.sources),
      opsStat(tr('Overdue'), c.due_sources),
      opsStat(tr('Recent failures'), c.source_errors),
    ],
    queue: [
      opsTabs.queue,
      opsStat(tr('Runnable jobs'), scheduler?.runnable ?? tr('Not measured')),
      opsStat(tr('Longest wait'), scheduler ? scheduler.oldest_seconds + tr(' s') : tr('Not measured')),
      small(tr('Excludes requests waiting for approval or prerequisites.')),
    ],
    deliveries: [
      opsTabs.deliveries,
      opsStat(tr('Queued'), c.webhook_pending),
      opsStat(tr('Completed'), c.webhook_delivered),
      opsStat(tr('Final failure'), c.webhook_failed),
    ],
    catalog: [
      tr('Catalog'),
      opsStat(tr('Repository'), c.repositories),
      opsStat(tr('Version'), c.versions),
      opsStat(tr('Unique objects'), c.known_objects),
      opsStat(tr('Logical size'), bytes(c.known_object_bytes)),
      small(tr('Includes pending proxy downloads and temporary uploads.')),
    ],
  };
  // Persist layout only. A hidden widget must never hide an alert.
  const key = 'operations:' + JSON.stringify([session.dev, session.name]);
  const defaults = Object.keys(widgets);
  let order = defaults.slice();
  try {
    const saved = JSON.parse(localStorage.getItem(key));
    if (Array.isArray(saved)) order = [...new Set(saved.filter((id) => defaults.includes(id)))];
  } catch {
    /* Layout preferences are optional. */
  }
  const controls = el('details', { class: 'panel account-row' });
  const cards = div('cards');
  function draw() {
    function update(next) {
      order = next;
      try {
        localStorage.setItem(key, JSON.stringify(order));
      } catch {
        notice(tr('Cannot save preferences in this browser.'));
      }
      draw();
    }
    controls.set(
      el('summary', {}, tr('Widget settings')),
      ...defaults.map((id) => {
        const input = el('input', {
          type: 'checkbox',
          checked: order.includes(id),
          change: () => update(input.checked ? [...order, id] : order.filter((k) => k !== id)),
        });
        return div(
          'row wrap spread',
          check(widgets[id][0], input),
          order.indexOf(id) > 0 &&
            btn(widgets[id][0] + tr(' Move to front'), () =>
              update([id, ...order.filter((k) => k !== id)]),
            ),
        );
      }),
    );
    cards.set(
      ...order.map((id) => {
        const [name, ...stats] = widgets[id];
        return div('card', opsHeading(name, id !== 'catalog' && link(tr('Details'), opsUrl(id))), stats);
      }),
    );
  }
  draw();
  return div(
    'stack',
    el('h2', {}, tr('Needs attention')),
    alerts.length ? div('panel', alerts) : small(tr('No warnings for the items checked.')),
    controls,
    cards,
    small(tr('Traffic and backup verification history are unavailable.')),
  );
}

async function startupView() {
  const report = await api('/startup');
  const labels = {
    cli: tr('Command line'),
    file: tr('File'),
    environment: localized('Environment', '환경 변수'),
    default: tr('Default'),
    unset: tr('Unspecified'),
    invalid: tr('Error'),
  };
  const list = el(panels['startup-settings'], {});
  list.viewProps = { entries: report.settings, invalid: Boolean(report.error), sources: labels };
  return div(
    'stack',
    opsHeading(tr('Startup settings'), badge(tr('Applies on restart'))),
    small(
      tr(
        'Estimates use saved settings with the current command line and environment. Check paths and ports on the host.',
      ),
    ),
    div(
      'card',
      opsStat(tr('Config file'), report.config),
      opsStat(tr('Path source'), labels[report.config_source]),
      opsStat(tr('Admin listener'), report.management),
      opsStat(tr('Distribution listener'), report.distribution || tr('Same as admin')),
    ),
    report.error && div('card', badge(tr('Check configuration'), 'delete'), report.error),
    div(
      'box stack',
      localized(
        'Read only. Edit the configuration file or service on the host. CLI flags override environment variables, then file settings. Check the result before restarting.',
        '읽기 전용입니다. 호스트에서 설정 파일이나 서비스 실행 옵션을 수정하세요. 명령행, 환경 변수, 설정 파일 순으로 우선합니다. 재시작 전에 검사하세요.',
      ),
      mono('pkgpod config check --host'),
      mono('pkgpod settings list --changed'),
      div(
        'row wrap',
        link(tr('Operations'), opsUrl('overview')),
        link(tr('Signing keys'), accountUrl('keys')),
        link(tr('Public distribution'), accountUrl('distributions')),
      ),
    ),
    div('startup-settings', list),
    configurationTransfer(),
  );
}

async function operationsView(session, tab) {
  if (!Object.hasOwn(opsTabs, tab)) tab = 'overview';
  // Avoid a full catalog and disk sample on tabs that only use their own reports.
  const [data, sources] = await Promise.all([
    ['overview', 'sync', 'queue', 'storage', 'deliveries'].includes(tab)
      ? sharedRead('/diagnostics')
      : null,
    ['overview', 'sync', 'queue'].includes(tab) ? sharedRead('/sources') : [],
  ]);
  const body = {
    startup: startupView,
    doctor: inspectHealth,
    permissions: inspectAccess,
    events: inspectEvents,
    overview: () => opsOverview(session, data, sources),
    audit: publicationAudit,
    storage: () => opsStorage(data),
    queue: () => queueView(session, sources, data.scheduler),
    alerts: async () => opsAlerts(await api('/alerts')),
    deliveries: async () => div('stack', opsDeliveries(data.catalog), await deliveryList()),
    sync: () =>
      div(
        'stack',
        opsHeading(tr('Sync status'), link(tr('Mirrors and proxies'), sourcesUrl)),
        opsScheduler(data.scheduler),
        sources.length
          ? div(
              'panel',
              sources.map((s) => opsSource(s, data.observed_at)),
            )
          : small(tr('No upstreams connected.')),
        opsBandwidth(data.bandwidth),
      ),
  };
  return [
    title(
      tr('Operations'),
      btn(localized('Refresh', '새로 고침'), () => navigate(), '', 'refresh'),
      data && when(data.observed_at) + tr(' as of · Auto-refresh off'),
    ),
    el(
      'nav',
      { class: 'row tabs', 'aria-label': tr('Operations details') },
      Object.entries(opsTabs).map(([id, name]) =>
        el('a', { href: opsUrl(id), 'aria-current': tab === id ? 'page' : null }, name),
      ),
    ),
    await body[tab](),
  ];
}

async function publicationAudit() {
  const { report } = await api('/audit?limit=1');
  const list = div('panel');
  const status = el('p', { role: 'status' });
  const period = (n) => (n ? n + tr(' days') : tr('Keep forever'));
  const verify = btn(tr('Verify chain'), async () => {
    verify.props.disabled = true;
    status.text = tr('Verifying audit records.');
    try {
      const { head, anchor } = await api('/audit/verify');
      status.text =
        tr('Verified · Retained records ') + (head.seq - anchor.seq) + tr(' · Last ID ') + head.seq;
    } catch (err) {
      status.text = tr('Verification failed · ') + explain(err);
    } finally {
      verify.props.disabled = false;
    }
  });
  const days = el('input', {
    type: 'number',
    min: 0,
    max: 36500,
    required: true,
    value: report.keep_days,
  });
  const preview = btn(tr('Preview retention'), async () => {
    if (!days.element.reportValidity()) return;
    // Keep the trigger focusable while the confirmation is prepared.
    if (preview.props['aria-disabled'] != null) return;
    preview.props['aria-disabled'] = 'true';
    try {
      const plan = await api('/audit/retention/preview', { keep_days: days.valueAsNumber });
      const count = plan.through.seq - plan.anchor.seq;
      editor(
        'operations-publicationAudit',
        tr('Change audit retention'),
        [
          opsStat(tr('Retention'), period(plan.previous_days) + ' → ' + period(plan.keep_days)),
          opsStat(tr('Records to delete now'), count + localized('', '건')),
          count > 0 && small(tr('Deletion range #') + (plan.anchor.seq + 1) + ' ~ #' + plan.through.seq),
          small(
            plan.keep_days
              ? tr('Expired records are deleted daily. This cannot be undone.')
              : tr('Deleted records cannot be restored.'),
          ),
        ],
        tr('Apply retention'),
        () => api('/audit/retention', plan),
      );
    } catch (err) {
      notice(explain(err));
    } finally {
      preview.props['aria-disabled'] = null;
    }
  });
  let through = report.head.seq;
  const more = btn(tr('Older records'), async () => {
    more.props.disabled = true;
    try {
      await load();
    } catch (err) {
      notice(explain(err));
    } finally {
      more.props.disabled = false;
    }
  });
  async function load() {
    const after = Math.max(report.anchor.seq, through - 20);
    const { entries } = await api('/audit' + query({ after, through, limit: 20 }));
    for (const a of entries.reverse()) {
      list.add(
        div(
          'account-row stack',
          div(
            'row wrap',
            mono('#' + a.seq),
            el('strong', {}, a.repo),
            mono('v' + a.previous + ' → v' + a.version),
            small(when(a.created_at)),
          ),
          div(
            'row wrap',
            tr('Requested by'),
            a.requester || tr('No record'),
            tr('· Job'),
            mono(a.request_id),
            a.event_id && small(tr('Event #') + a.event_id),
          ),
          a.plan_id &&
            div(
              'row wrap',
              tr('Plans'),
              mono(a.plan_id),
              tr('· Reviewer'),
              a.approvers.join(', ') || tr('None'),
            ),
          a.rollback_from != null && small(tr('Rollback target v') + a.rollback_from),
          el('details', {}, el('summary', {}, tr('Chain hash')), mono(a.digest)),
        ),
      );
    }
    through = after;
    more.props.hidden = through <= report.anchor.seq;
  }
  if (report.head.seq > report.anchor.seq) await load();
  else {
    more.props.hidden = true;
    list.add(div('account-row', tr('No retained records.')));
  }
  const command = 'pkgpod audit export --output audit.jsonl';
  return div(
    'stack',
    opsHeading(tr('Publication audit log'), verify),
    small(
      tr('Checked daily from startup. Last deleted ID ') +
        report.anchor.seq +
        tr(' · Current ') +
        period(report.keep_days),
    ),
    status,
    div('row wrap', field(tr('Retention days (0 keeps forever)'), days), preview),
    div('row wrap', mono(command), copy(tr('Copy export command'), command)),
    list,
    more,
  );
}

function opsAlerts({ rules, reviews, history }) {
  const states = {
    watching: tr('Watching'),
    pending: tr('Checking duration'),
    open: tr('Triggered'),
    acknowledged: tr('Acknowledged'),
    resolved: tr('Recovered'),
    completed: tr('Resolved'),
    disabled: tr('Stopped'),
  };
  const actions = {
    opened: tr('Initial notification'),
    matched: tr('Condition met'),
    reminder: tr('Reminder'),
    resolved: tr('Confirm recovery'),
    ack: tr('Acknowledge'),
    assign: tr('Assign'),
    note: tr('Note'),
    mute: tr('Mute'),
    unmute: tr('Unmute'),
    reviewed: tr('Review complete'),
    enabled: tr('Apply rule'),
    disabled: tr('Stop rule'),
  };
  function edit(rule) {
    const json = el('textarea', { rows: 12, required: true, spellcheck: 'false', class: 'mono' });
    json.value = JSON.stringify(
      rule || {
        id: 'usage',
        revision: 0,
        enabled: true,
        event: 'repository.bytes',
        target: 'sample',
        threshold: 100,
        recover: 50,
        delay: 0,
        repeat: 0,
        severity: 'warning',
        action: 'review',
        owner: 'ops',
      },
      null,
      2,
    );
    const samples = el('input', { value: '100,120,50', required: true });
    const elapsed = el('input', { value: 0, type: 'number', min: 0, max: 2592000, required: true });
    const result = div('stack');
    let checked;
    json.props.onInput =
      samples.props.onInput =
      elapsed.props.onInput =
        () => {
          checked = null;
          result.set();
        };
    const test = btn(tr('Simulate'), async () => {
      const source = json.value;
      try {
        const trial = await api('/alerts/trial', {
          rule: JSON.parse(source),
          samples: samples.value
            .trim()
            .split(/[,\s]+/)
            .map(Number),
          elapsed: elapsed.valueAsNumber,
        });
        if (source !== json.value || !result.active) return;
        checked = source;
        const target = trial.rules[0].rule;
        result.set(
          el(
            'strong',
            {},
            target.target +
              ' · ' +
              target.action +
              tr(' · Review requested ') +
              trial.reviews.length +
              localized('', '건'),
          ),
          small(trial.history.map((n) => actions[n.action]).join(' → ') || tr('No notifications')),
        );
      } catch (err) {
        result.text = explain(err);
      }
    });
    editor(
      'operations-edit',
      tr('Alert rules'),
      [
        field(tr('Rule JSON'), json),
        small(
          tr(
            'Choose repository.bytes, repository.version, sync.failed, sync.overdue, channel.changed, file.submitted or gate.passed.',
          ),
        ),
        small(
          tr(
            'Choose inbox, review or webhook. Webhooks send real events to the registered destination after saving.',
          ),
        ),
        field(tr('Simulated value'), samples),
        field(tr('Seconds since last sample'), elapsed),
        test,
        result,
        small(
          tr(
            'Simulation sends and saves nothing. Revisions stop pending observations and keep existing requests.',
          ),
        ),
      ],
      tr('Save rule'),
      () => {
        if (checked !== json.value) throw new Error(tr('Simulate the edited rule first.'));
        return api('/alerts/rules', JSON.parse(checked));
      },
    );
  }
  function control(s, action) {
    const note = el('input', {
      maxlength: 1024,
      required: ['mute', 'reviewed', 'note'].includes(action),
    });
    const owner = el('input', { value: s.owner, required: true, maxlength: 128 });
    const duration = el('input', { type: 'number', value: 60, min: 1, max: 43200, required: true });
    editor(
      'operations-control',
      actions[action],
      [
        small(s.rule.id + ' · ' + s.rule.target + tr(' · Event ') + s.incident),
        action === 'assign' && field(tr('Owner'), owner),
        action === 'mute' && field(tr('Mute duration (minutes)'), duration),
        field(action === 'mute' ? tr('Reason for muting') : tr('Resolution note'), note),
        small(tr('The alert remains active after acknowledgement until recovery conditions hold.')),
      ],
      actions[action],
      () =>
        api('/alerts/control', {
          id: s.rule.id,
          revision: s.rule.revision,
          incident: s.incident,
          action,
          note: note.value,
          owner: owner.value,
          until: action === 'mute' ? Math.floor(Date.now() / 1000) + duration.valueAsNumber * 60 : 0,
        }),
    );
  }
  const rows = rules.map((s) => {
    const muted = s.muted_until * 1000 > Date.now();
    const choices = ['assign', 'note', muted ? 'unmute' : 'mute'];
    if (s.state === 'open') choices.unshift('ack');
    return div(
      'card',
      opsHeading(s.rule.id, badge(states[s.state])),
      small(
        s.rule.event +
          ' · ' +
          s.rule.target +
          ' · ' +
          s.rule.severity +
          tr(' · Revision ') +
          s.rule.revision,
      ),
      opsStat(tr('Assigned to'), s.owner || tr('Unspecified')),
      opsStat(tr('Latest value'), s.metric),
      opsStat(tr('Occurrences'), s.count),
      s.first && small(tr('First ') + when(s.first) + tr(' · Latest ') + when(s.last)),
      muted && small(tr('Muted until ') + when(s.muted_until) + ' · ' + s.reason),
      s.note && small(s.note),
      div(
        'row wrap',
        btn(tr('Edit rule'), () => edit(s.rule)),
        s.rule.enabled && choices.map((a) => btn(actions[a], () => control(s, a))),
      ),
    );
  });
  return div(
    'stack',
    opsHeading(
      tr('Alert rules'),
      btn(tr('New alert rule'), () => edit(), 'primary', 'plus'),
    ),
    rows.length ? div('cards', rows) : small(tr('No alert rules.')),
    el('h3', {}, tr('Pending review')),
    reviews.length
      ? div(
          'panel',
          reviews.map((n) =>
            div(
              'row wrap spread account-row',
              small(n.status.rule.target + ' · ' + n.status.rule.id + ' · ' + n.status.reference),
              btn(tr('Review complete'), () => control(n.status, 'reviewed')),
            ),
          ),
        )
      : small(tr('No pending reviews.')),
    el('h3', {}, tr('Recent notifications and activity')),
    history.map((n) =>
      div(
        'row wrap spread account-row',
        who(n.status.rule.id),
        small(when(n.created_at)),
        badge(actions[n.action]),
        small(n.actor),
        n.status.note && small(n.status.note),
        n.delivery_id && btn(tr('Webhook history'), () => showDelivery(n.delivery_id)),
      ),
    ),
  );
}

// Operations reports are fetched only from the administrator workspace.
async function inspectHealth() {
  const t = localized;
  const { security: s, repositories, volumes, cache } = await api('/inspection');
  const status = (ok, name, where) =>
    div(
      'row wrap spread',
      link(name, where),
      badge(ok ? t('OK', '정상') : t('Review', '확인 필요'), ok ? 'edit' : 'delete'),
    );
  const list = div('panel');
  const render = (filter) => {
    list.set(
      ...repositories
        .filter((r) => r.name.includes(filter))
        .map((r) => {
          const published = r.version !== null;
          const root = r.host ? 'https://' + r.host + '/' + (r.prefix ? r.prefix + '/' : '') : '';
          return div(
            'stack account-row',
            div(
              'row wrap',
              link(r.name, route(r.name)),
              badge(formats[r.format] || r.format),
              small(r.mode),
              mono('HEAD v' + r.head),
              published
                ? badge(t('Public v', '공개 v') + r.version, r.version !== r.head ? 'delete' : 'edit')
                : badge(t('Unpublished', '미배포')),
              !!r.sync_error && badge(t('Sync failed', '동기화 실패'), 'delete'),
            ),
            published &&
              div(
                'row wrap',
                mono(root),
                copy(tr('Public URL'), root),
                link(t('Inspect publication', '배포 상세'), distributionRoute(r.name)),
                r.listing === 1 && badge(t('Directory listing', '디렉터리 공개')),
              ),
            published &&
              r.format === 'deb' &&
              small('InRelease × ' + r.inrelease + ' · ' + r.fingerprint),
            r.last_sync && small(when(r.last_sync) + ' · ' + r.files + ' · ' + bytes(r.bytes)),
            div(
              'row wrap',
              mono('pkgpod distribution check ' + r.name + (published ? ' --external' : '')),
              link(t('Settings', '설정'), route(r.name, '/overview')),
            ),
          );
        }),
    );
  };
  render('');
  return div(
    'stack',
    opsHeading(t('Instance checks', '서버 진단'), badge('SQLite · ' + s.schema)),
    div(
      'card',
      status(s.authentication === 1, t('Account authentication', '계정 인증'), accountUrl('users')),
      status(
        !s.expiring_tokens,
        t('Tokens expiring within 7 days', '7일 이내 만료 토큰') + ' · ' + s.expiring_tokens,
        accountUrl('tokens'),
      ),
      status(
        !s.failed_jobs,
        t('Failed syncs in 24 hours', '24시간 내 동기화 실패') + ' · ' + s.failed_jobs,
        opsUrl('queue'),
      ),
      ...volumes.map((v, i) =>
        status(
          v.online && !v.reserve_blocked && v.usable_bytes > v.total_bytes / 5,
          tr('Volume ') + i + ' · ' + bytes(v.usable_bytes) + ' ' + t('writable', '쓰기 가능'),
          opsUrl('storage'),
        ),
      ),
      cache && status(cache.online, tr('SSD read cache'), opsUrl('storage')),
    ),
    small(
      t(
        'Catalog state only. Run the command on the client to test HTTPS reachability. A pinned public version can differ by design.',
        '카탈로그 기준입니다. 외부 HTTPS 연결은 클라이언트에서 표시된 명령으로 확인하세요. 공개 버전은 의도적으로 고정할 수도 있습니다.',
      ),
    ),
    search(tr('Search repositories'), render),
    list,
  );
}

function inspectAccess() {
  const t = localized;
  const subject = select(t('Subject', '조회 대상'), [
    ['user', t('User', '사용자')],
    ['team', t('Team', '팀')],
    ['anonymous', t('Anonymous', '익명')],
  ]);
  const input = () => el('input', { type: 'text', autocomplete: 'off' });
  const name = input(),
    repo = input(),
    path = input(),
    remove = input();
  const results = div('stack'),
    error = alertBox();
  const form = el(
    'form',
    { class: 'card stack' },
    field(t('Identity', '주체'), subject),
    field(t('User or team name', '사용자 또는 팀 이름'), name),
    field(t('Repository (empty for all)', '저장소 (비우면 전체)'), repo),
    field(t('Optional file path', '파일 경로 (선택)'), path),
    field(t('Simulate leaving this team', '탈퇴를 가정할 팀'), remove),
    small(
      t(
        'Read-only. Full removal includes directory memberships. Repository roles and path grants are shown separately.',
        '읽기 전용입니다. 외부 동기화 소속까지 해제된 상황을 가정합니다. 저장소 역할과 경로 권한을 따로 표시합니다.',
      ),
    ),
    error,
    el('button', { class: 'primary' }, t('Explain access', '권한 확인')),
  );
  function clear() {
    results.set();
    error.text = '';
  }
  form.props.onInput = clear;
  subject.props.onChange = () => {
    name.props.disabled = subject.value === 'anonymous';
    remove.props.disabled = subject.value !== 'user';
  };
  form.props.onSubmit = async (event) => {
    event.preventDefault();
    clear();
    const params = { view: 'access' };
    if (!name.props.disabled) {
      if (!name.value.trim()) {
        name.focus();
        return;
      }
      params[subject.value] = name.value.trim();
    }
    if (repo.value) params.repo = repo.value.trim();
    if (path.value) params.path = path.value.trim();
    if (!remove.props.disabled && remove.value) params.remove_team = remove.value.trim();
    try {
      const data = await api('/inspection' + query(params));
      const rights = (x) =>
        div(
          'row wrap',
          ...[
            [tr('Read'), x.read],
            [t('Publish', '게시'), x.publish],
            [t('Delete', '삭제'), x.delete],
            [t('Manage', '관리'), x.repository.manage],
            [t('Approve', '승인'), x.repository.approve],
            [t('Release', '배포'), x.repository.release],
          ].map(([k, v]) => badge((v ? '✓ ' : '× ') + k, v ? 'edit' : 'subtle')),
        );
      results.set(
        !data.repositories.length
          ? small(tr('No results'))
          : div(
              'stack',
              data.administrator && badge(t('Server administrator', '서버 관리자')),
              !data.enabled && badge(t('Disabled account', '비활성 계정'), 'delete'),
              ...data.repositories.map((r) =>
                div(
                  'card stack',
                  el('strong', {}, r.repo),
                  small(t('Files API and repository roles', '파일 API와 저장소 역할')),
                  rights(r.current),
                  r.published &&
                    link(t('Separate public snapshot', '별도 공개 배포본'), distributionRoute(r.repo)),
                  ...r.grants.map((g) =>
                    mono([g.kind, g.name, g.role, g.prefix].filter(Boolean).join(' · ')),
                  ),
                  data.remove_team &&
                    div(
                      'stack',
                      small(t('After leaving ', '탈퇴 후 ') + data.remove_team),
                      rights(r.after),
                    ),
                ),
              ),
              data.tokens.length > 0 &&
                div(
                  'box stack',
                  small(t('Review these token IDs', '검토할 토큰 ID')),
                  data.tokens.map((a) => mono([a.id, a.role, a.team].filter(Boolean).join(' · '))),
                ),
            ),
      );
    } catch (err) {
      error.text = explain(err);
    }
  };
  return div('stack', form, results);
}

async function inspectEvents() {
  const t = localized;
  const { events } = await api('/inspection?view=events');
  const entries = div('panel');
  function render(value) {
    const hits = events.filter((row) =>
      Object.values(row).join(' ').toLowerCase().includes(value.toLowerCase()),
    );
    entries.set(
      ...hits.map((row) =>
        div(
          'row wrap account-row',
          small(when(row.at)),
          badge(row.kind),
          el('strong', {}, row.event),
          row.actor,
          row.repo && link(row.repo, route(row.repo)),
          mono(row.detail),
        ),
      ),
    );
    if (!hits.length) entries.add(noMatches());
  }
  render('');
  return div(
    'stack',
    small(
      t(
        'Latest 200 token, publication, sync and trash records. For verified publication history see Audit log.',
        '토큰·게시·동기화·휴지통의 최근 200건입니다. 게시 기록 검증은 감사 로그를 이용하세요.',
      ),
    ),
    search(t('Filter recent events', '최근 이벤트 검색'), render),
    entries,
  );
}

function usagePanel() {
  const t = localized,
    results = div('stack'),
    name = el('input', { placeholder: t('All repositories', '전체 저장소') });
  const action = btn(t('Calculate usage', '사용량 계산'), async () => {
    action.props.disabled = true;
    try {
      const repo = name.value.trim();
      const r = await api('/inspection' + query(repo ? { view: 'usage', repo } : { view: 'usage' }));
      results.set(
        opsStat(t('Live logical bytes', '현재 논리 사용량'), bytes(r.logical_bytes)),
        opsStat(t('Unique live content', '현재 중복 제거 후'), bytes(r.unique_bytes)),
        opsStat(
          t('Shared content savings', '중복 제거 절감량'),
          bytes(r.logical_bytes - r.unique_bytes),
        ),
        opsStat(t('Only in history', '이력 전용'), bytes(r.history_only_bytes)),
        opsStat(t('Unexpired staged uploads', '유효한 임시 업로드'), bytes(r.staged_bytes)),
        opsStat(
          t('New distinct content in 7 days', '최근 7일 신규 고유 콘텐츠'),
          bytes(r.new_unique_bytes_7d),
        ),
        opsStat(
          t('Estimated new content in 30 days', '30일간 신규 콘텐츠 예상량'),
          bytes(r.estimate.additional_logical_bytes_30d),
        ),
        opsStat(
          t('Writable across distinct filesystems', '전체 파일시스템 쓰기 가능 용량'),
          bytes(r.estimate.writable_bytes),
        ),
        small(
          t(
            'Assumes the last week repeats. Excludes replica writes, cleanup and cache activity. Use the offline cleanup preview for reclaimable space.',
            '지난주 증가량이 유지된다고 가정하며 복제·정리·캐시는 제외합니다. 실제 회수 가능 공간은 오프라인 정리 미리보기로 확인하세요.',
          ),
        ),
        small(
          t(
            'Logical catalog estimates. History can still be referenced by public snapshots. Proxy content can be remote.',
            '카탈로그 기준 추정치입니다. 이력은 공개 버전에서 참조할 수 있고 프록시 본문은 원격에 있을 수 있습니다.',
          ),
        ),
      );
    } catch (err) {
      results.text = explain(err);
    } finally {
      action.props.disabled = false;
    }
  });
  return div('card stack', field(t('Repository usage', '저장소 사용량'), name), action, results);
}

function jobTools(job) {
  const t = localized,
    status = div('stack');
  const current = el('div', { role: 'status' });
  const watch = el('input', { type: 'checkbox' });
  let timer;
  const update = async () => {
    if (!watch.checked || !watch.active) return;
    if (document.hidden) {
      timer = setTimeout(update, 5000);
      return;
    }
    try {
      const info = await api('/queue/' + job.id);
      if (!watch.checked || !watch.active) return;
      current.set(
        div(
          'row wrap',
          queueState(info.state),
          small(when(Math.floor(Date.now() / 1000))),
          small(t('Attempts · ', '시도 횟수 · ') + info.attempts.length),
          small(queueReason(info)),
        ),
      );
      if (info.state !== job.state) {
        watch.checked = false;
        current.add(btn(t('Show new state', '새 상태 보기'), () => navigate()));
        return;
      }
      timer = setTimeout(update, 5000);
    } catch (err) {
      current.text = explain(err);
      watch.checked = false;
    }
  };
  watch.props.onChange = () => {
    clearTimeout(timer);
    if (watch.checked) update();
  };
  const download = btn(t('Export job JSON', '작업 JSON 저장'), () => {
    const url = URL.createObjectURL(
      new Blob([JSON.stringify(job, null, 2)], { type: 'application/json' }),
    );
    const a = el('a', { href: url, download: 'sync-' + job.id + '.json' });
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  });
  const controls = div('row wrap', download);
  if (job.ended_at === null)
    controls.add(check(t('Watch status every 5 seconds', '5초마다 상태 확인'), watch));
  if (job.state === 'failed') {
    const request = crypto.randomUUID();
    const retry = btn(t('Retry this job', '이 작업 재시도'), async () => {
      retry.props.disabled = true;
      try {
        const result = await api('/queue', { ...job.input, request_id: request });
        location.hash = queueUrl(result.id);
      } catch (err) {
        current.text = explain(err);
        retry.props.disabled = false;
      }
    });
    controls.add(retry);
    status.add(
      small(
        t(
          'Retry keeps the base, prerequisites and approval requirement. A changed base needs a new job.',
          '재시도는 기준 버전과 선행 작업, 승인 조건을 유지합니다. 기준 버전이 바뀌면 새 작업을 등록하세요.',
        ),
      ),
    );
  }
  status.add(controls, current);
  return status;
}

function configurationTransfer() {
  const t = localized,
    input = el('input', { type: 'file', accept: '.json,application/json' }),
    grants = el('input', { type: 'checkbox' });
  const status = el('pre', { role: 'status' }),
    actions = div('row wrap');
  const reset = () => {
    actions.set();
    status.text = '';
  };
  input.props.onChange = grants.props.onChange = reset;
  const save = btn(t('Export definitions', '정의 내보내기'), async () => {
    reset();
    try {
      const data = await api('/inspection?view=configuration');
      const url = URL.createObjectURL(
        new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }),
      );
      el('a', { href: url, download: 'pkgpod-configuration.json' }).click();
      setTimeout(() => URL.revokeObjectURL(url), 5000);
    } catch (err) {
      status.text = explain(err);
    }
  });
  const preview = btn(t('Preview import', '가져오기 미리보기'), async () => {
    reset();
    if (!input.element.files.length || input.element.files[0].size > 8388608) {
      status.text = t('Choose a JSON file up to 8 MiB.', '8 MiB 이하의 JSON 파일을 선택하세요.');
      return;
    }
    const run = async (body) => {
      input.props.disabled = grants.props.disabled = preview.props.disabled = save.props.disabled = true;
      try {
        if (new Blob([JSON.stringify(body)]).size > 2097152) {
          status.text = t(
            'Import exceeds 2 MiB. Split the repository list into smaller manifests.',
            '가져오기 요청이 2 MiB를 초과합니다. 저장소 목록을 여러 파일로 나누세요.',
          );
          return;
        }
        const result = await api('/configuration/import', body);
        status.text = JSON.stringify(result, null, 2);
        if (!body.apply && result.create.length && !result.conflicts.length) {
          actions.add(
            btn(t('Create listed repositories', '목록의 저장소 만들기'), () => {
              reset();
              run({ ...body, apply: true });
            }),
          );
        }
      } catch (err) {
        status.text = explain(err);
      } finally {
        input.props.disabled =
          grants.props.disabled =
          preview.props.disabled =
          save.props.disabled =
            false;
      }
    };
    try {
      const file = input.element.files[0],
        include_grants = grants.checked,
        manifest = JSON.parse(await file.text());
      if (file === input.element.files[0] && include_grants === grants.checked)
        await run({ manifest, include_grants, apply: false });
    } catch {
      status.text = t('Cannot read configuration JSON.', '설정 JSON을 읽을 수 없습니다.');
    }
  });
  return el(
    'details',
    { class: 'card stack' },
    el('summary', {}, t('Transfer repository settings', '저장소 설정 이전')),
    small(
      t(
        'Export includes account names and access rules. Store privately. Import only creates new hosted repositories. Review addresses, keys, retention and other modes separately.',
        '내보낸 파일에는 계정명과 권한이 포함됩니다. 안전하게 보관하세요. 새 hosted 저장소만 생성합니다. 주소, 키, 보존 정책과 다른 방식의 저장소는 별도 검토하세요.',
      ),
    ),
    save,
    field(t('Configuration JSON', '설정 JSON'), input),
    check(
      t('Grant access to matching users and teams', '이름이 일치하는 사용자와 팀에 권한 부여'),
      grants,
    ),
    preview,
    status,
    actions,
  );
}

export { opsTabs, opsUrl, showDelivery, startupView, operationsView };
