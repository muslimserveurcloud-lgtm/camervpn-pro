-- =====================================================================
-- CAMER VPN — Script SQL complet Supabase (ré-exécutable sans risque)
-- =====================================================================
-- Important :
-- - Aucune clé privée Ed25519 ni jeton Telegram n'est stocké dans ce script.
-- - La clé privée Ed25519 pour les clés hors ligne KMR3 doit rester dans
--   un secret Supabase Edge Function (ex. KMR3_ED25519_PRIVATE_KEY).
-- - Toutes les vérifications de blocage, expiration et quota sont faites
--   côté serveur (PostgreSQL SECURITY DEFINER).
-- - Les consommations négatives sont refusées.
-- =====================================================================

create extension if not exists pgcrypto;

-- ---------------------------------------------------------------------
-- 1. TABLES PRINCIPALES
-- ---------------------------------------------------------------------

create table if not exists public.admins (
  id uuid primary key default gen_random_uuid(),
  user_id uuid unique not null references auth.users(id) on delete cascade,
  email text not null,
  nom text,
  role text not null default 'reseller' check (role in ('owner', 'admin', 'partner', 'reseller')),
  active boolean not null default true,
  credits_bytes bigint not null default 0 check (credits_bytes >= 0),
  reseller_code text unique,
  parent_id uuid references public.admins(id) on delete set null,
  telegram_chat_id text,
  payout_number text,
  created_at timestamptz not null default now()
);

create table if not exists public.app_settings (
  id integer primary key default 1 check (id = 1),
  app_name text not null default 'CAMER VPN',
  latest_version_code integer not null default 1,
  min_version_code integer not null default 1,
  latest_version_name text not null default '1.0.0',
  apk_url text not null default '',
  apk_sha256 text not null default '',
  allowed_signatures_sha256 text[] not null default '{}',
  group_url text not null default '',
  welcome_message text not null default 'Bienvenue sur CAMER VPN !',
  orange_merchant_code text not null default '',
  mtn_merchant_code text not null default '',
  free_daily_bytes bigint not null default 524288000 check (free_daily_bytes >= 0),
  free_enabled boolean not null default true,
  force_update boolean not null default false,
  min_security_level text not null default 'standard' check (min_security_level in ('low', 'standard', 'strict')),
  updated_at timestamptz not null default now()
);

insert into public.app_settings (id) values (1) on conflict (id) do nothing;
-- Code marchand MTN MoMoPay de CAMER VPN (USSD officiel MTN : *126*4*CODE*MONTANT#)
-- Mis seulement s'il est encore vide : un code change dans le panneau n'est jamais ecrase.
update public.app_settings set mtn_merchant_code = '64373914'
where id = 1 and coalesce(trim(mtn_merchant_code), '') = '';

create table if not exists public.servers (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  country_code text not null default 'CM',
  flag text not null default '🇨🇲',
  carrier text not null default 'all' check (carrier in ('orange', 'mtn', 'camtel', 'all')),
  protocol text not null check (protocol in (
    'ssh', 'ssh_ssl', 'websocket', 'request',
    'v2ray', 'vless', 'vmess', 'trojan', 'shadowsocks',
    'singbox', 'slowdns', 'hysteria', 'udp'
  )),
  host text not null,
  port integer not null check (port between 1 and 65535),
  ssh_port integer,
  ssl_port integer,
  sni text,
  payload text,
  proxy_host text,
  proxy_port integer,
  -- Multi-liens (un lien par ligne pour rotation V2Ray/Xray)
  raw_links text,
  username text,
  password text,
  uuid text,
  dns_server text,
  nameserver text,
  public_key text,
  obfs text,
  udpgw_port integer default 7300,
  is_free boolean not null default false,
  is_active boolean not null default true,
  locked boolean not null default true,
  quota_bytes bigint check (quota_bytes is null or quota_bytes >= 0),
  used_bytes bigint not null default 0 check (used_bytes >= 0),
  note text,
  sort_order integer not null default 100,
  expires_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.codes (
  id uuid primary key default gen_random_uuid(),
  code text unique not null,
  label text,
  owner_admin_id uuid references public.admins(id) on delete set null,
  max_devices integer not null default 1 check (max_devices >= 1),
  quota_bytes bigint not null default 10737418240 check (quota_bytes >= 0),
  used_bytes bigint not null default 0 check (used_bytes >= 0),
  duration_days integer not null default 30 check (duration_days >= 1),
  activated_at timestamptz,
  expires_at timestamptz,
  is_test boolean not null default false,
  blocked boolean not null default false,
  block_reason text,
  offline_key_hash text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.devices (
  id uuid primary key default gen_random_uuid(),
  android_id text unique not null,
  install_id text,
  code_id uuid references public.codes(id) on delete set null,
  session_token_hash text,
  device_model text,
  os_version text,
  app_version_code integer,
  is_rooted boolean not null default false,
  security_flags text[] not null default '{}',
  blocked boolean not null default false,
  block_reason text,
  free_day date,
  free_used_bytes bigint not null default 0 check (free_used_bytes >= 0),
  total_used_bytes bigint not null default 0 check (total_used_bytes >= 0),
  last_sync_at timestamptz,
  last_seen_at timestamptz not null default now(),
  created_at timestamptz not null default now()
);

create table if not exists public.device_server_usage (
  id uuid primary key default gen_random_uuid(),
  device_id uuid not null references public.devices(id) on delete cascade,
  server_id uuid not null references public.servers(id) on delete cascade,
  code_id uuid references public.codes(id) on delete set null,
  used_bytes bigint not null default 0 check (used_bytes >= 0),
  updated_at timestamptz not null default now(),
  unique (device_id, server_id)
);

create table if not exists public.app_messages (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  body text not null,
  level text not null default 'info' check (level in ('info', 'promo', 'alert', 'welcome')),
  link_url text,
  target_carrier text default 'all',
  target_code_id uuid references public.codes(id) on delete cascade,
  is_active boolean not null default true,
  created_by uuid references public.admins(id) on delete set null,
  created_at timestamptz not null default now(),
  expires_at timestamptz
);

create table if not exists public.app_message_reads (
  message_id uuid not null references public.app_messages(id) on delete cascade,
  device_id uuid not null references public.devices(id) on delete cascade,
  seen_at timestamptz not null default now(),
  primary key (message_id, device_id)
);

create table if not exists public.pay_plans (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  description text,
  price_fcfa integer not null check (price_fcfa > 0),
  duration_days integer not null check (duration_days >= 1),
  quota_bytes bigint not null check (quota_bytes > 0),
  max_devices integer not null default 1 check (max_devices >= 1),
  is_active boolean not null default true,
  sort_order integer not null default 100,
  created_at timestamptz not null default now()
);

create table if not exists public.pay_orders (
  id uuid primary key default gen_random_uuid(),
  reference text unique not null,
  plan_id uuid not null references public.pay_plans(id),
  device_id uuid references public.devices(id) on delete set null,
  operator text not null check (operator in ('orange', 'mtn')),
  payer_phone text not null,
  amount_fcfa integer not null check (amount_fcfa > 0),
  reseller_code text,
  reseller_admin_id uuid references public.admins(id) on delete set null,
  status text not null default 'pending' check (status in ('pending', 'claimed', 'paid', 'rejected', 'expired')),
  claimed_tx_ref text,
  claimed_at timestamptz,
  issued_code_id uuid references public.codes(id) on delete set null,
  paid_at timestamptz,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default (now() + interval '2 hours')
);

create table if not exists public.security_events (
  id uuid primary key default gen_random_uuid(),
  device_id uuid references public.devices(id) on delete set null,
  android_id text,
  event_type text not null,
  detail jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

create index if not exists idx_codes_code on public.codes(code);
create index if not exists idx_devices_android_id on public.devices(android_id);
create index if not exists idx_devices_code_id on public.devices(code_id);
create index if not exists idx_servers_active on public.servers(is_active, is_free, sort_order);
create index if not exists idx_pay_orders_ref on public.pay_orders(reference);

-- ---------------------------------------------------------------------
-- 2. SÉCURITÉ RLS (aucun accès direct anonyme aux tables sensibles)
-- ---------------------------------------------------------------------

alter table public.admins enable row level security;
alter table public.app_settings enable row level security;
alter table public.servers enable row level security;
alter table public.codes enable row level security;
alter table public.devices enable row level security;
alter table public.device_server_usage enable row level security;
alter table public.app_messages enable row level security;
alter table public.app_message_reads enable row level security;
alter table public.pay_plans enable row level security;
alter table public.pay_orders enable row level security;
alter table public.security_events enable row level security;

create or replace function public.is_panel_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.admins
    where user_id = auth.uid()
      and active = true
      and role in ('owner', 'admin')
  );
$$;

drop policy if exists "admins_owner_all" on public.admins;
create policy "admins_owner_all" on public.admins
  for all to authenticated
  using (public.is_panel_admin() or user_id = auth.uid())
  with check (public.is_panel_admin());

drop policy if exists "settings_admin_all" on public.app_settings;
create policy "settings_admin_all" on public.app_settings
  for all to authenticated
  using (public.is_panel_admin())
  with check (public.is_panel_admin());

drop policy if exists "servers_admin_all" on public.servers;
create policy "servers_admin_all" on public.servers
  for all to authenticated
  using (public.is_panel_admin())
  with check (public.is_panel_admin());

drop policy if exists "codes_admin_all" on public.codes;
create policy "codes_admin_all" on public.codes
  for all to authenticated
  using (public.is_panel_admin() or owner_admin_id in (select id from public.admins where user_id = auth.uid() and active = true))
  with check (public.is_panel_admin() or owner_admin_id in (select id from public.admins where user_id = auth.uid() and active = true));

drop policy if exists "devices_admin_read" on public.devices;
create policy "devices_admin_read" on public.devices
  for all to authenticated
  using (public.is_panel_admin())
  with check (public.is_panel_admin());

drop policy if exists "messages_admin_all" on public.app_messages;
create policy "messages_admin_all" on public.app_messages
  for all to authenticated
  using (public.is_panel_admin())
  with check (public.is_panel_admin());

drop policy if exists "plans_admin_all" on public.pay_plans;
create policy "plans_admin_all" on public.pay_plans
  for all to authenticated
  using (public.is_panel_admin())
  with check (public.is_panel_admin());

drop policy if exists "orders_admin_all" on public.pay_orders;
create policy "orders_admin_all" on public.pay_orders
  for all to authenticated
  using (public.is_panel_admin())
  with check (public.is_panel_admin());

drop policy if exists "events_admin_read" on public.security_events;
create policy "events_admin_read" on public.security_events
  for select to authenticated
  using (public.is_panel_admin());

-- ---------------------------------------------------------------------
-- 3. UTILITAIRE INTERNE : vérification du jeton de session appareil
-- ---------------------------------------------------------------------

create or replace function public._camer_verify_device(
  p_android_id text,
  p_session_token text
)
returns public.devices
language plpgsql
security definer
set search_path = public
as $$
declare
  v_dev public.devices;
begin
  if coalesce(trim(p_android_id), '') = '' or coalesce(trim(p_session_token), '') = '' then
    raise exception 'unauthorized: missing credentials';
  end if;

  select * into v_dev
  from public.devices
  where android_id = trim(p_android_id);

  if not found then
    raise exception 'unauthorized: device not found';
  end if;

  if v_dev.session_token_hash is distinct from encode(digest(p_session_token, 'sha256'), 'hex') then
    raise exception 'unauthorized: invalid session token';
  end if;

  if v_dev.blocked then
    raise exception 'device_blocked: %', coalesce(v_dev.block_reason, 'Appareil bloqué');
  end if;

  return v_dev;
end;
$$;

revoke all on function public._camer_verify_device(text, text) from public, anon, authenticated;

-- ---------------------------------------------------------------------
-- 4. LES 11 FONCTIONS RPC DEMANDÉES
-- ---------------------------------------------------------------------

-- 4.1 app_config : versionCode, signature SHA-256, root, niveau sécurité
create or replace function public.app_config(
  p_version_code integer default 0,
  p_signature_sha256 text default '',
  p_is_rooted boolean default false,
  p_android_id text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_s public.app_settings;
  v_sig_ok boolean := true;
  v_update_required boolean := false;
begin
  select * into v_s from public.app_settings where id = 1;

  if array_length(v_s.allowed_signatures_sha256, 1) is not null then
    v_sig_ok := upper(trim(coalesce(p_signature_sha256, ''))) = any (
      select upper(x) from unnest(v_s.allowed_signatures_sha256) as x
    );
  end if;

  v_update_required := v_s.force_update or (coalesce(p_version_code, 0) < v_s.min_version_code);

  if p_is_rooted and p_android_id is not null then
    insert into public.security_events (android_id, event_type, detail)
    values (p_android_id, 'root_detected', jsonb_build_object('version_code', p_version_code));
  end if;

  if not v_sig_ok then
    insert into public.security_events (android_id, event_type, detail)
    values (p_android_id, 'signature_mismatch', jsonb_build_object('sha256', p_signature_sha256));
  end if;

  return jsonb_build_object(
    'server_time_ms', (extract(epoch from now()) * 1000)::bigint,
    'app_name', v_s.app_name,
    'latest_version_code', v_s.latest_version_code,
    'min_version_code', v_s.min_version_code,
    'latest_version_name', v_s.latest_version_name,
    'update_required', v_update_required,
    'apk_url', v_s.apk_url,
    'apk_sha256', v_s.apk_sha256,
    'signature_valid', v_sig_ok,
    'min_security_level', v_s.min_security_level,
    'root_blocked', (v_s.min_security_level = 'strict' and coalesce(p_is_rooted, false)),
    'group_url', v_s.group_url,
    'welcome_message', v_s.welcome_message,
    'free_enabled', v_s.free_enabled,
    'free_daily_bytes', v_s.free_daily_bytes,
    'orange_merchant_code', v_s.orange_merchant_code,
    'mtn_merchant_code', v_s.mtn_merchant_code
  );
end;
$$;

-- 4.2 app_identity_sync : restauration après réinstallation via ANDROID_ID
create or replace function public.app_identity_sync(
  p_android_id text,
  p_install_id text default null,
  p_device_model text default null,
  p_os_version text default null,
  p_app_version_code integer default null,
  p_is_rooted boolean default false
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_dev public.devices;
  v_code public.codes;
  v_token text;
begin
  if coalesce(trim(p_android_id), '') = '' then
    return jsonb_build_object('ok', false, 'error', 'android_id requis');
  end if;

  v_token := encode(gen_random_bytes(32), 'hex');

  insert into public.devices (
    android_id, install_id, device_model, os_version, app_version_code, is_rooted, session_token_hash, last_seen_at
  )
  values (
    trim(p_android_id), p_install_id, p_device_model, p_os_version, p_app_version_code,
    coalesce(p_is_rooted, false), encode(digest(v_token, 'sha256'), 'hex'), now()
  )
  on conflict (android_id) do update set
    install_id = coalesce(excluded.install_id, public.devices.install_id),
    device_model = coalesce(excluded.device_model, public.devices.device_model),
    os_version = coalesce(excluded.os_version, public.devices.os_version),
    app_version_code = coalesce(excluded.app_version_code, public.devices.app_version_code),
    is_rooted = public.devices.is_rooted or excluded.is_rooted,
    session_token_hash = encode(digest(v_token, 'sha256'), 'hex'),
    last_seen_at = now()
  returning * into v_dev;

  if v_dev.blocked then
    return jsonb_build_object(
      'ok', false,
      'blocked', true,
      'error', coalesce(v_dev.block_reason, 'Appareil bloqué'),
      'server_time_ms', (extract(epoch from now()) * 1000)::bigint
    );
  end if;

  if v_dev.code_id is not null then
    select * into v_code from public.codes where id = v_dev.code_id;
  end if;

  return jsonb_build_object(
    'ok', true,
    'server_time_ms', (extract(epoch from now()) * 1000)::bigint,
    'session_token', v_token,
    'device_id', v_dev.id,
    'restored', (v_code.id is not null),
    'code', case when v_code.id is not null then jsonb_build_object(
      'code', v_code.code,
      'label', v_code.label,
      'quota_bytes', v_code.quota_bytes,
      'used_bytes', v_code.used_bytes,
      'remaining_bytes', greatest(0, v_code.quota_bytes - v_code.used_bytes),
      'expires_at', v_code.expires_at,
      'blocked', v_code.blocked
    ) else null end
  );
end;
$$;

-- 4.3 app_activate : activation par code, 1 appareil par défaut sauf panel
create or replace function public.app_activate(
  p_code text,
  p_android_id text,
  p_device_model text default null,
  p_os_version text default null,
  p_app_version_code integer default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_code public.codes;
  v_dev public.devices;
  v_bound_count integer;
  v_token text;
  v_servers jsonb;
begin
  if coalesce(trim(p_code), '') = '' or coalesce(trim(p_android_id), '') = '' then
    return jsonb_build_object('ok', false, 'error', 'Code et identifiant appareil requis');
  end if;

  select * into v_code
  from public.codes
  where upper(code) = upper(trim(p_code))
  for update;

  if not found then
    return jsonb_build_object('ok', false, 'error', 'Code invalide');
  end if;

  if v_code.blocked then
    return jsonb_build_object('ok', false, 'error', coalesce(v_code.block_reason, 'Code bloqué'));
  end if;

  if v_code.expires_at is not null and v_code.expires_at <= now() then
    return jsonb_build_object('ok', false, 'error', 'Code expiré');
  end if;

  if v_code.used_bytes >= v_code.quota_bytes then
    return jsonb_build_object('ok', false, 'error', 'Quota épuisé');
  end if;

  select count(*) into v_bound_count
  from public.devices
  where code_id = v_code.id
    and android_id <> trim(p_android_id);

  if v_bound_count >= v_code.max_devices then
    return jsonb_build_object(
      'ok', false,
      'error', 'Ce code est déjà lié à un autre appareil'
    );
  end if;

  -- Première activation : démarre la durée
  if v_code.activated_at is null then
    update public.codes
    set activated_at = now(),
        expires_at = coalesce(expires_at, now() + make_interval(days => v_code.duration_days)),
        updated_at = now()
    where id = v_code.id
    returning * into v_code;
  end if;

  v_token := encode(gen_random_bytes(32), 'hex');

  insert into public.devices (
    android_id, code_id, session_token_hash, device_model, os_version, app_version_code, last_seen_at
  )
  values (
    trim(p_android_id), v_code.id, encode(digest(v_token, 'sha256'), 'hex'),
    p_device_model, p_os_version, p_app_version_code, now()
  )
  on conflict (android_id) do update set
    code_id = v_code.id,
    session_token_hash = encode(digest(v_token, 'sha256'), 'hex'),
    device_model = coalesce(excluded.device_model, public.devices.device_model),
    os_version = coalesce(excluded.os_version, public.devices.os_version),
    app_version_code = coalesce(excluded.app_version_code, public.devices.app_version_code),
    last_seen_at = now()
  returning * into v_dev;

  if v_dev.blocked then
    return jsonb_build_object('ok', false, 'error', coalesce(v_dev.block_reason, 'Appareil bloqué'));
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
    'id', s.id, 'name', s.name, 'flag', s.flag, 'country_code', s.country_code,
    'carrier', s.carrier, 'protocol', s.protocol, 'host', s.host, 'port', s.port,
    'ssh_port', s.ssh_port, 'ssl_port', s.ssl_port, 'sni', s.sni, 'payload', s.payload,
    'proxy_host', s.proxy_host, 'proxy_port', s.proxy_port, 'raw_links', s.raw_links,
    'username', s.username, 'password', s.password, 'uuid', s.uuid,
    'dns_server', s.dns_server, 'nameserver', s.nameserver, 'public_key', s.public_key,
    'obfs', s.obfs, 'udpgw_port', s.udpgw_port, 'is_free', s.is_free,
    'locked', s.locked, 'quota_bytes', s.quota_bytes, 'used_bytes', s.used_bytes,
    'note', s.note, 'expires_at', s.expires_at
  ) order by s.sort_order asc, s.name asc), '[]'::jsonb)
  into v_servers
  from public.servers s
  where s.is_active = true
    and (s.expires_at is null or s.expires_at > now())
    and (s.quota_bytes is null or s.used_bytes < s.quota_bytes);

  return jsonb_build_object(
    'ok', true,
    'server_time_ms', (extract(epoch from now()) * 1000)::bigint,
    'session_token', v_token,
    'device_id', v_dev.id,
    'code', jsonb_build_object(
      'code', v_code.code,
      'quota_bytes', v_code.quota_bytes,
      'used_bytes', v_code.used_bytes,
      'remaining_bytes', greatest(0, v_code.quota_bytes - v_code.used_bytes),
      'expires_at', v_code.expires_at,
      'max_devices', v_code.max_devices
    ),
    'servers', v_servers
  );
end;
$$;

-- 4.4 app_sync : télémétrie toutes les 60 s, refuse consommation négative
create or replace function public.app_sync(
  p_android_id text,
  p_session_token text,
  p_server_usages jsonb default '[]'::jsonb,
  p_security_flags text[] default '{}'
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_dev public.devices;
  v_code public.codes;
  v_item jsonb;
  v_delta bigint;
  v_server_id uuid;
  v_total_delta bigint := 0;
  v_servers jsonb;
  v_blocked boolean := false;
  v_reason text := null;
begin
  v_dev := public._camer_verify_device(p_android_id, p_session_token);

  -- Valider et cumuler chaque delta par serveur
  for v_item in select * from jsonb_array_elements(coalesce(p_server_usages, '[]'::jsonb))
  loop
    v_delta := coalesce((v_item->>'bytes')::bigint, 0);
    if v_delta < 0 then
      raise exception 'invalid_usage: negative bytes rejected';
    end if;
    if v_delta = 0 then
      continue;
    end if;

    v_server_id := (v_item->>'server_id')::uuid;

    insert into public.device_server_usage (device_id, server_id, code_id, used_bytes, updated_at)
    values (v_dev.id, v_server_id, v_dev.code_id, v_delta, now())
    on conflict (device_id, server_id) do update set
      used_bytes = public.device_server_usage.used_bytes + v_delta,
      updated_at = now();

    update public.servers
    set used_bytes = used_bytes + v_delta, updated_at = now()
    where id = v_server_id;

    v_total_delta := v_total_delta + v_delta;
  end loop;

  -- Mettre à jour l'appareil (compteur qui ne redescend jamais)
  update public.devices
  set total_used_bytes = total_used_bytes + v_total_delta,
      security_flags = case
        when array_length(p_security_flags, 1) is not null then p_security_flags
        else security_flags
      end,
      last_sync_at = now(),
      last_seen_at = now()
  where id = v_dev.id
  returning * into v_dev;

  if array_length(p_security_flags, 1) is not null then
    insert into public.security_events (device_id, android_id, event_type, detail)
    values (v_dev.id, v_dev.android_id, 'security_guard_flag', jsonb_build_object('flags', p_security_flags));
  end if;

  -- Vérifier le code côté serveur
  if v_dev.code_id is not null then
    update public.codes
    set used_bytes = used_bytes + v_total_delta, updated_at = now()
    where id = v_dev.code_id
    returning * into v_code;

    if v_code.blocked then
      v_blocked := true;
      v_reason := coalesce(v_code.block_reason, 'Code bloqué');
    elsif v_code.expires_at is not null and v_code.expires_at <= now() then
      v_blocked := true;
      v_reason := 'Code expiré';
    elsif v_code.used_bytes >= v_code.quota_bytes then
      v_blocked := true;
      v_reason := 'Quota épuisé';
    end if;
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
    'id', s.id, 'name', s.name, 'flag', s.flag, 'country_code', s.country_code,
    'carrier', s.carrier, 'protocol', s.protocol, 'host', s.host, 'port', s.port,
    'ssh_port', s.ssh_port, 'ssl_port', s.ssl_port, 'sni', s.sni, 'payload', s.payload,
    'proxy_host', s.proxy_host, 'proxy_port', s.proxy_port, 'raw_links', s.raw_links,
    'username', s.username, 'password', s.password, 'uuid', s.uuid,
    'dns_server', s.dns_server, 'nameserver', s.nameserver, 'public_key', s.public_key,
    'obfs', s.obfs, 'udpgw_port', s.udpgw_port, 'is_free', s.is_free,
    'locked', s.locked, 'quota_bytes', s.quota_bytes, 'used_bytes', s.used_bytes,
    'note', s.note, 'expires_at', s.expires_at
  ) order by s.sort_order asc, s.name asc), '[]'::jsonb)
  into v_servers
  from public.servers s
  where s.is_active = true
    and (s.expires_at is null or s.expires_at > now())
    and (s.quota_bytes is null or s.used_bytes < s.quota_bytes)
    and (v_code.id is not null or s.is_free = true);

  return jsonb_build_object(
    'ok', not v_blocked,
    'blocked', v_blocked,
    'reason', v_reason,
    'server_time_ms', (extract(epoch from now()) * 1000)::bigint,
    'accepted_bytes', v_total_delta,
    'remaining_bytes', case when v_code.id is not null then greatest(0, v_code.quota_bytes - v_code.used_bytes) else 0 end,
    'expires_at', v_code.expires_at,
    'servers', case when v_blocked then '[]'::jsonb else v_servers end
  );
end;
$$;

-- 4.5 app_free : forfait gratuit quotidien (compteur monotone)
create or replace function public.app_free(
  p_android_id text,
  p_session_token text,
  p_used_bytes_delta bigint default 0
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_dev public.devices;
  v_s public.app_settings;
  v_today date := (now() at time zone 'Africa/Douala')::date;
  v_servers jsonb;
  v_remaining bigint;
begin
  if coalesce(p_used_bytes_delta, 0) < 0 then
    raise exception 'invalid_usage: negative free bytes rejected';
  end if;

  v_dev := public._camer_verify_device(p_android_id, p_session_token);
  select * into v_s from public.app_settings where id = 1;

  if not v_s.free_enabled then
    return jsonb_build_object('ok', false, 'error', 'Forfait gratuit désactivé');
  end if;

  if v_dev.free_day is distinct from v_today then
    update public.devices
    set free_day = v_today,
        free_used_bytes = p_used_bytes_delta,
        last_seen_at = now()
    where id = v_dev.id
    returning * into v_dev;
  else
    -- Le compteur ne redescend jamais dans la même journée
    update public.devices
    set free_used_bytes = free_used_bytes + p_used_bytes_delta,
        last_seen_at = now()
    where id = v_dev.id
    returning * into v_dev;
  end if;

  v_remaining := greatest(0, v_s.free_daily_bytes - v_dev.free_used_bytes);

  if v_remaining <= 0 then
    return jsonb_build_object(
      'ok', false,
      'error', 'Forfait gratuit quotidien épuisé',
      'server_time_ms', (extract(epoch from now()) * 1000)::bigint,
      'free_used_bytes', v_dev.free_used_bytes,
      'free_daily_bytes', v_s.free_daily_bytes,
      'remaining_bytes', 0,
      'servers', '[]'::jsonb
    );
  end if;

  select coalesce(jsonb_agg(jsonb_build_object(
    'id', s.id, 'name', s.name, 'flag', s.flag, 'country_code', s.country_code,
    'carrier', s.carrier, 'protocol', s.protocol, 'host', s.host, 'port', s.port,
    'ssh_port', s.ssh_port, 'ssl_port', s.ssl_port, 'sni', s.sni, 'payload', s.payload,
    'proxy_host', s.proxy_host, 'proxy_port', s.proxy_port, 'raw_links', s.raw_links,
    'username', s.username, 'password', s.password, 'uuid', s.uuid,
    'dns_server', s.dns_server, 'nameserver', s.nameserver, 'public_key', s.public_key,
    'obfs', s.obfs, 'udpgw_port', s.udpgw_port, 'is_free', true,
    'locked', true, 'note', s.note, 'expires_at', s.expires_at
  ) order by s.sort_order asc, s.name asc), '[]'::jsonb)
  into v_servers
  from public.servers s
  where s.is_active = true
    and s.is_free = true
    and (s.expires_at is null or s.expires_at > now());

  return jsonb_build_object(
    'ok', true,
    'server_time_ms', (extract(epoch from now()) * 1000)::bigint,
    'day', v_today,
    'free_used_bytes', v_dev.free_used_bytes,
    'free_daily_bytes', v_s.free_daily_bytes,
    'remaining_bytes', v_remaining,
    'servers', v_servers
  );
end;
$$;

-- 4.6 app_messages_list : notifications panneau + statut lu/non lu
create or replace function public.app_messages_list(
  p_android_id text,
  p_session_token text
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_dev public.devices;
  v_items jsonb;
  v_unread integer;
begin
  v_dev := public._camer_verify_device(p_android_id, p_session_token);

  select coalesce(jsonb_agg(jsonb_build_object(
    'id', m.id,
    'title', m.title,
    'body', m.body,
    'level', m.level,
    'link_url', m.link_url,
    'created_at', m.created_at,
    'seen', (r.message_id is not null)
  ) order by m.created_at desc), '[]'::jsonb)
  into v_items
  from public.app_messages m
  left join public.app_message_reads r
    on r.message_id = m.id and r.device_id = v_dev.id
  where m.is_active = true
    and (m.expires_at is null or m.expires_at > now())
    and (m.target_code_id is null or m.target_code_id = v_dev.code_id);

  select count(*) into v_unread
  from public.app_messages m
  left join public.app_message_reads r
    on r.message_id = m.id and r.device_id = v_dev.id
  where m.is_active = true
    and (m.expires_at is null or m.expires_at > now())
    and (m.target_code_id is null or m.target_code_id = v_dev.code_id)
    and r.message_id is null;

  return jsonb_build_object(
    'ok', true,
    'unread_count', v_unread,
    'messages', v_items
  );
end;
$$;

-- 4.7 app_messages_seen : marquer des notifications comme lues
create or replace function public.app_messages_seen(
  p_android_id text,
  p_session_token text,
  p_message_ids uuid[]
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_dev public.devices;
  v_id uuid;
begin
  v_dev := public._camer_verify_device(p_android_id, p_session_token);

  foreach v_id in array coalesce(p_message_ids, '{}')
  loop
    insert into public.app_message_reads (message_id, device_id, seen_at)
    values (v_id, v_dev.id, now())
    on conflict (message_id, device_id) do nothing;
  end loop;

  return jsonb_build_object('ok', true);
end;
$$;

-- 4.8 app_pay_plans : liste des forfaits payants
create or replace function public.app_pay_plans()
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_s public.app_settings;
  v_plans jsonb;
begin
  select * into v_s from public.app_settings where id = 1;

  select coalesce(jsonb_agg(jsonb_build_object(
    'id', p.id,
    'name', p.name,
    'description', p.description,
    'price_fcfa', p.price_fcfa,
    'duration_days', p.duration_days,
    'quota_bytes', p.quota_bytes,
    'max_devices', p.max_devices
  ) order by p.sort_order asc, p.price_fcfa asc), '[]'::jsonb)
  into v_plans
  from public.pay_plans p
  where p.is_active = true;

  return jsonb_build_object(
    'ok', true,
    'orange_merchant_code', v_s.orange_merchant_code,
    'mtn_merchant_code', v_s.mtn_merchant_code,
    'plans', v_plans
  );
end;
$$;

-- 4.9 app_pay_create : créer une commande Orange Money / MTN MoMo
create or replace function public.app_pay_create(
  p_android_id text,
  p_session_token text,
  p_plan_id uuid,
  p_operator text,
  p_payer_phone text,
  p_reseller_code text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_dev public.devices;
  v_plan public.pay_plans;
  v_s public.app_settings;
  v_reseller_id uuid;
  v_ref text;
  v_ussd text;
  v_order public.pay_orders;
begin
  v_dev := public._camer_verify_device(p_android_id, p_session_token);

  if p_operator not in ('orange', 'mtn') then
    return jsonb_build_object('ok', false, 'error', 'Opérateur invalide (orange ou mtn)');
  end if;

  select * into v_plan from public.pay_plans where id = p_plan_id and is_active = true;
  if not found then
    return jsonb_build_object('ok', false, 'error', 'Forfait introuvable');
  end if;

  select * into v_s from public.app_settings where id = 1;

  if coalesce(trim(p_reseller_code), '') <> '' then
    select id into v_reseller_id
    from public.admins
    where upper(reseller_code) = upper(trim(p_reseller_code)) and active = true;
  end if;

  v_ref := 'CVPN-' || upper(substr(encode(gen_random_bytes(4), 'hex'), 1, 8));

  if p_operator = 'mtn' and coalesce(trim(v_s.mtn_merchant_code), '') = '' then
    return jsonb_build_object('ok', false, 'error', 'Code marchand MTN non configure');
  end if;
  if p_operator = 'orange' and coalesce(trim(v_s.orange_merchant_code), '') = '' then
    return jsonb_build_object('ok', false, 'error', 'Code marchand Orange non configure');
  end if;

  if p_operator = 'orange' then
    v_ussd := '#150*46*' || v_s.orange_merchant_code || '*' || v_plan.price_fcfa || '*2#';
  else
    v_ussd := '*126*4*' || v_s.mtn_merchant_code || '*' || v_plan.price_fcfa || '#';
  end if;

  insert into public.pay_orders (
    reference, plan_id, device_id, operator, payer_phone, amount_fcfa,
    reseller_code, reseller_admin_id
  ) values (
    v_ref, v_plan.id, v_dev.id, p_operator, trim(p_payer_phone), v_plan.price_fcfa,
    nullif(upper(trim(coalesce(p_reseller_code, ''))), ''), v_reseller_id
  ) returning * into v_order;

  return jsonb_build_object(
    'ok', true,
    'reference', v_order.reference,
    'amount_fcfa', v_order.amount_fcfa,
    'operator', v_order.operator,
    'ussd_code', v_ussd,
    'status', v_order.status,
    'expires_at', v_order.expires_at
  );
end;
$$;

-- 4.10 app_pay_status : vérifier l'état d'une commande
create or replace function public.app_pay_status(
  p_android_id text,
  p_session_token text,
  p_reference text
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_dev public.devices;
  v_order public.pay_orders;
  v_code text;
begin
  v_dev := public._camer_verify_device(p_android_id, p_session_token);

  select * into v_order
  from public.pay_orders
  where reference = trim(p_reference)
    and device_id = v_dev.id;

  if not found then
    return jsonb_build_object('ok', false, 'error', 'Commande introuvable');
  end if;

  if v_order.issued_code_id is not null then
    select code into v_code from public.codes where id = v_order.issued_code_id;
  end if;

  return jsonb_build_object(
    'ok', true,
    'reference', v_order.reference,
    'status', v_order.status,
    'amount_fcfa', v_order.amount_fcfa,
    'operator', v_order.operator,
    'activation_code', v_code,
    'paid_at', v_order.paid_at
  );
end;
$$;

-- 4.11 app_pay_claim : le client déclare "J'ai payé" (l'admin valide ensuite)
create or replace function public.app_pay_claim(
  p_android_id text,
  p_session_token text,
  p_reference text,
  p_tx_ref text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_dev public.devices;
  v_order public.pay_orders;
begin
  v_dev := public._camer_verify_device(p_android_id, p_session_token);

  update public.pay_orders
  set status = case when status = 'pending' then 'claimed' else status end,
      claimed_tx_ref = coalesce(nullif(trim(p_tx_ref), ''), claimed_tx_ref),
      claimed_at = coalesce(claimed_at, now())
  where reference = trim(p_reference)
    and device_id = v_dev.id
  returning * into v_order;

  if not found then
    return jsonb_build_object('ok', false, 'error', 'Commande introuvable');
  end if;

  return jsonb_build_object(
    'ok', true,
    'reference', v_order.reference,
    'status', v_order.status
  );
end;
$$;

-- Autoriser uniquement les fonctions RPC publiques à anon/authenticated
grant execute on function public.app_config(integer, text, boolean, text) to anon, authenticated;
grant execute on function public.app_identity_sync(text, text, text, text, integer, boolean) to anon, authenticated;
grant execute on function public.app_activate(text, text, text, text, integer) to anon, authenticated;
grant execute on function public.app_sync(text, text, jsonb, text[]) to anon, authenticated;
grant execute on function public.app_free(text, text, bigint) to anon, authenticated;
grant execute on function public.app_messages_list(text, text) to anon, authenticated;
grant execute on function public.app_messages_seen(text, text, uuid[]) to anon, authenticated;
grant execute on function public.app_pay_plans() to anon, authenticated;
grant execute on function public.app_pay_create(text, text, uuid, text, text, text) to anon, authenticated;
grant execute on function public.app_pay_status(text, text, text) to anon, authenticated;
grant execute on function public.app_pay_claim(text, text, text, text) to anon, authenticated;
