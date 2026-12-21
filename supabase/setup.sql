-- ============================================================
-- Onetrace database setup
-- Paste this whole file into Supabase > SQL Editor > New query > Run.
-- Safe to run again: it keeps existing data.
-- ============================================================

create extension if not exists pgcrypto with schema extensions;

-- Private schema: not reachable from the public API at all.
create schema if not exists ot;
revoke all on schema ot from public;
do $$ begin
  execute 'revoke all on schema ot from anon, authenticated';
exception when undefined_object then null; end $$;

create table if not exists ot.stores(
  id text primary key,
  name text not null,
  city text not null default '',
  active boolean not null default true,
  sort int not null default 0
);

create table if not exists ot.products(
  id text primary key,
  name text not null,
  cat smallint not null default 0,          -- 0 Phones 1 Tablets 2 Wearables 3 TV & audio 4 Appliances
  price numeric not null default 0,
  base_target int not null default 1,
  active boolean not null default true,
  sort int not null default 0
);

create table if not exists ot.staff(
  id text primary key,
  name text not null,
  role text not null default 'promoter' check (role in ('promoter','manager')),
  store_id text references ot.stores(id),
  pin_hash text not null,
  must_change boolean not null default false,
  active boolean not null default true,
  since date not null default ((now() at time zone 'Asia/Karachi')::date),
  fails int not null default 0,
  locked_until timestamptz
);

create table if not exists ot.assignments(
  staff_id text references ot.staff(id) on delete cascade,
  product_id text references ot.products(id) on delete cascade,
  target int not null default 1,
  sys_qty int not null default 0,
  primary key(staff_id, product_id)
);

create table if not exists ot.logs(
  staff_id text references ot.staff(id) on delete cascade,
  product_id text references ot.products(id) on delete cascade,
  day date not null,
  target int not null default 0,
  sys_qty int not null default 0,
  sold int not null default 0,
  updated_at timestamptz not null default now(),
  primary key(staff_id, product_id, day)
);
create index if not exists logs_upd on ot.logs(updated_at);
create index if not exists logs_day on ot.logs(day);

create table if not exists ot.day_status(
  staff_id text references ot.staff(id) on delete cascade,
  day date not null,
  status text not null default 'draft' check (status in ('draft','submitted','approved')),
  sent_at timestamptz,
  approved_by text,
  updated_at timestamptz not null default now(),
  primary key(staff_id, day)
);
create index if not exists ds_upd on ot.day_status(updated_at);

create table if not exists ot.sessions(
  token_hash text primary key,
  staff_id text references ot.staff(id) on delete cascade,
  kind text not null default 'app',
  created timestamptz not null default now(),
  expires timestamptz not null
);

create table if not exists ot.push_subs(
  endpoint text primary key,
  staff_id text references ot.staff(id) on delete cascade,
  sub jsonb not null,
  created timestamptz not null default now()
);

create table if not exists ot.secrets(k text primary key, v text not null);

create sequence if not exists ot.emp_seq start 1101;

-- Extra lock: row level security on, no policies, so nothing gets through except our functions.
alter table ot.stores enable row level security;
alter table ot.products enable row level security;
alter table ot.staff enable row level security;
alter table ot.assignments enable row level security;
alter table ot.logs enable row level security;
alter table ot.day_status enable row level security;
alter table ot.sessions enable row level security;
alter table ot.push_subs enable row level security;
alter table ot.secrets enable row level security;

-- ------------------------------------------------------------
-- Internal helpers (in the private schema, cannot be called from outside)
-- ------------------------------------------------------------
create or replace function ot.today() returns date language sql stable as
$$ select (now() at time zone 'Asia/Karachi')::date $$;

create or replace function ot.th(t text) returns text language sql immutable as
$$ select encode(extensions.digest(coalesce(t,''),'sha256'),'hex') $$;

create or replace function ot.who(p_token text, p_kind text default null) returns ot.staff
language plpgsql security definer set search_path = ot, extensions as $$
declare r ot.staff;
begin
  select s.* into r from ot.sessions x join ot.staff s on s.id = x.staff_id
   where x.token_hash = ot.th(p_token) and x.expires > now() and s.active
     and (p_kind is null or x.kind = p_kind);
  if r.id is null then raise exception 'signed_out' using errcode = '28000'; end if;
  return r;
end $$;

create or replace function ot.mgr(p_token text) returns ot.staff
language plpgsql security definer set search_path = ot, extensions as $$
declare r ot.staff := ot.who(p_token, 'app');
begin
  if r.role <> 'manager' then raise exception 'not_manager' using errcode = '42501'; end if;
  return r;
end $$;

create or replace function ot.check_pin(p text) returns void language plpgsql as $$
begin
  if p is null or p !~ '^[0-9]{4,6}$' then raise exception 'PIN must be 4 to 6 digits'; end if;
end $$;

create or replace function ot.staff_json(s ot.staff) returns jsonb language sql stable
security definer set search_path = ot as $$
  select jsonb_build_object('id',s.id,'name',s.name,'role',s.role,'store',s.store_id,'active',s.active,
    'since',s.since,'mustChange',s.must_change,
    'prods',coalesce((select jsonb_agg(jsonb_build_object('p',a.product_id,'t',a.target,'q',a.sys_qty) order by p.sort, a.product_id)
        from ot.assignments a join ot.products p on p.id=a.product_id where a.staff_id=s.id),'[]'::jsonb))
$$;

-- ------------------------------------------------------------
-- Public API (called by the apps with the public key; every call needs a session token)
-- ------------------------------------------------------------
create or replace function public.ot_login(p_id text, p_pin text) returns jsonb
language plpgsql security definer set search_path = ot, extensions as $$
declare s ot.staff; tok text;
begin
  select * into s from ot.staff where upper(id) = upper(trim(p_id)) and active;
  if s.id is null then return jsonb_build_object('error','Wrong ID or PIN'); end if;
  if s.locked_until is not null and s.locked_until > now() then
    return jsonb_build_object('error', format('Too many wrong tries. Try again in %s min', ceil(extract(epoch from s.locked_until-now())/60)));
  end if;
  if s.pin_hash <> crypt(coalesce(p_pin,''), s.pin_hash) then
    update ot.staff set fails = fails+1,
      locked_until = case when fails+1 >= 5 then now() + interval '10 minutes' else null end
     where id = s.id;
    return jsonb_build_object('error','Wrong ID or PIN');
  end if;
  update ot.staff set fails = 0, locked_until = null where id = s.id;
  tok := encode(gen_random_bytes(32),'hex');
  insert into ot.sessions(token_hash, staff_id, kind, expires) values (ot.th(tok), s.id, 'app', now() + interval '90 days');
  delete from ot.sessions where expires < now();
  return jsonb_build_object('token',tok,'id',s.id,'role',s.role,'name',s.name,'mustChange',s.must_change);
end $$;

create or replace function public.ot_logout(p_token text) returns void
language sql security definer set search_path = ot as
$$ delete from ot.sessions where token_hash = ot.th(p_token) $$;

create or replace function public.ot_change_pin(p_token text, p_old text, p_new text) returns void
language plpgsql security definer set search_path = ot, extensions as $$
declare s ot.staff := ot.who(p_token,'app');
begin
  if s.pin_hash <> crypt(coalesce(p_old,''), s.pin_hash) then raise exception 'Current PIN is wrong'; end if;
  perform ot.check_pin(p_new);
  update ot.staff set pin_hash = crypt(p_new, gen_salt('bf',8)), must_change = false where id = s.id;
end $$;

-- Everything the app needs to start
create or replace function public.ot_boot(p_token text) returns jsonb
language plpgsql security definer set search_path = ot as $$
declare s ot.staff := ot.who(p_token,'app');
begin
  return jsonb_build_object(
    'me', ot.staff_json(s),
    'today', ot.today(),
    'now', now(),
    'stores', (select coalesce(jsonb_agg(jsonb_build_object('id',id,'name',name,'city',city,'active',active) order by sort,id),'[]') from ot.stores),
    'products', (select coalesce(jsonb_agg(jsonb_build_object('id',id,'name',name,'c',cat,'price',price,'t',base_target,'active',active) order by sort,id),'[]') from ot.products),
    'staff', case when s.role='manager'
       then (select coalesce(jsonb_agg(ot.staff_json(x) order by x.role desc, x.id),'[]') from ot.staff x)
       else jsonb_build_array(ot.staff_json(s)) end);
end $$;

-- Logs changed since a time (rows: [staff, product, day, target, sysQty, sold]; st: [staff, day, status, sentAt])
create or replace function public.ot_sync(p_token text, p_since timestamptz default null) returns jsonb
language plpgsql security definer set search_path = ot as $$
declare s ot.staff := ot.who(p_token,'app'); y date := date_trunc('year', ot.today())::date; t0 timestamptz := now();
begin
  return jsonb_build_object('now', t0, 'today', ot.today(),
    'rows', (select coalesce(jsonb_agg(jsonb_build_array(l.staff_id,l.product_id,l.day,l.target,l.sys_qty,l.sold)),'[]')
             from ot.logs l where l.day >= y and (p_since is null or l.updated_at > p_since)
              and (s.role='manager' or l.staff_id=s.id)),
    'st', (select coalesce(jsonb_agg(jsonb_build_array(d.staff_id,d.day,d.status,d.sent_at)),'[]')
             from ot.day_status d where d.day >= y and (p_since is null or d.updated_at > p_since)
              and (s.role='manager' or d.staff_id=s.id)));
end $$;

-- Promoter saves today's sales. p_items = {"P01": 3, "P05": 1}
create or replace function public.ot_save_day(p_token text, p_items jsonb, p_submit boolean) returns text
language plpgsql security definer set search_path = ot as $$
declare s ot.staff := ot.who(p_token,'app'); d date := ot.today(); cur text; k text; v int;
begin
  select status into cur from ot.day_status where staff_id=s.id and day=d;
  if cur = 'approved' then raise exception 'Today is already approved by your manager'; end if;
  for k, v in select key, greatest(0, least(9999, coalesce((value #>> '{}')::int,0))) from jsonb_each(coalesce(p_items,'{}'::jsonb)) loop
    insert into ot.logs(staff_id,product_id,day,target,sys_qty,sold,updated_at)
      select s.id, a.product_id, d, a.target, a.sys_qty, v, now() from ot.assignments a
       where a.staff_id=s.id and a.product_id=k
    on conflict (staff_id,product_id,day) do update set sold=excluded.sold, updated_at=now();
  end loop;
  -- make sure every assigned product has a row for today
  insert into ot.logs(staff_id,product_id,day,target,sys_qty,sold)
    select s.id,a.product_id,d,a.target,a.sys_qty,0 from ot.assignments a where a.staff_id=s.id
  on conflict do nothing;
  insert into ot.day_status(staff_id,day,status,sent_at,updated_at)
    values (s.id,d,case when p_submit then 'submitted' else 'draft' end, case when p_submit then now() end, now())
  on conflict (staff_id,day) do update set
    status = case when p_submit then 'submitted' else ot.day_status.status end,
    sent_at = case when p_submit then now() else ot.day_status.sent_at end,
    updated_at = now();
  return (select status from ot.day_status where staff_id=s.id and day=d);
end $$;

-- Manager: approve one promoter's day, or everyone who has sent (p_staff null)
create or replace function public.ot_approve(p_token text, p_staff text, p_day date default null) returns int
language plpgsql security definer set search_path = ot as $$
declare m ot.staff := ot.mgr(p_token); n int;
begin
  update ot.day_status set status='approved', approved_by=m.id, updated_at=now()
   where day = coalesce(p_day, ot.today()) and status='submitted' and (p_staff is null or staff_id=p_staff);
  get diagnostics n = row_count; return n;
end $$;

-- Manager: send a day back to the promoter for changes
create or replace function public.ot_reopen(p_token text, p_staff text, p_day date default null) returns void
language plpgsql security definer set search_path = ot as $$
declare m ot.staff := ot.mgr(p_token);
begin
  update ot.day_status set status='draft', approved_by=null, updated_at=now()
   where staff_id=p_staff and day=coalesce(p_day, ot.today());
end $$;

-- Manager: set targets and system qty. p_rows = [{"s":"EMP-1101","p":"P01","t":3,"q":5}]
-- Changes apply from today on (today's figures are updated too).
create or replace function public.ot_set_targets(p_token text, p_rows jsonb) returns int
language plpgsql security definer set search_path = ot as $$
declare m ot.staff := ot.mgr(p_token); r jsonb; n int := 0; d date := ot.today();
begin
  for r in select * from jsonb_array_elements(coalesce(p_rows,'[]')) loop
    update ot.assignments set
      target = coalesce((r->>'t')::int, target), sys_qty = coalesce((r->>'q')::int, sys_qty)
     where staff_id = r->>'s' and product_id = r->>'p';
    if found then n := n+1;
      update ot.logs set target = coalesce((r->>'t')::int, target), sys_qty = coalesce((r->>'q')::int, sys_qty), updated_at=now()
       where staff_id = r->>'s' and product_id = r->>'p' and day = d;
    end if;
  end loop;
  return n;
end $$;

-- Manager: add a promoter or manager. Returns the new ID.
create or replace function public.ot_add_staff(p_token text, p_name text, p_store text, p_pin text, p_role text default 'promoter') returns text
language plpgsql security definer set search_path = ot, extensions as $$
declare m ot.staff := ot.mgr(p_token); nid text;
begin
  perform ot.check_pin(p_pin);
  if coalesce(trim(p_name),'') = '' then raise exception 'Name is needed'; end if;
  loop
    nid := case when p_role='manager' then 'MGR-' else 'EMP-' end || nextval('ot.emp_seq');
    exit when not exists(select 1 from ot.staff where id=nid);
  end loop;
  insert into ot.staff(id,name,role,store_id,pin_hash,must_change)
    values (nid, trim(p_name), coalesce(p_role,'promoter'), p_store, crypt(p_pin, gen_salt('bf',8)), true);
  return nid;
end $$;

create or replace function public.ot_update_staff(p_token text, p_id text, p_name text, p_store text, p_active boolean) returns void
language plpgsql security definer set search_path = ot as $$
declare m ot.staff := ot.mgr(p_token);
begin
  if p_id = m.id and p_active = false then raise exception 'You cannot switch off your own account'; end if;
  update ot.staff set name=coalesce(nullif(trim(p_name),''),name), store_id=coalesce(p_store,store_id), active=coalesce(p_active,active) where id=p_id;
  if p_active = false then delete from ot.sessions where staff_id=p_id; end if;
end $$;

create or replace function public.ot_reset_pin(p_token text, p_id text, p_pin text) returns void
language plpgsql security definer set search_path = ot, extensions as $$
declare m ot.staff := ot.mgr(p_token);
begin
  perform ot.check_pin(p_pin);
  update ot.staff set pin_hash=crypt(p_pin, gen_salt('bf',8)), must_change=true, fails=0, locked_until=null where id=p_id;
  delete from ot.sessions where staff_id=p_id;
end $$;

-- Manager: set which products a promoter sells. New ones start at the product's base target.
create or replace function public.ot_assign(p_token text, p_staff text, p_products text[]) returns void
language plpgsql security definer set search_path = ot as $$
declare m ot.staff := ot.mgr(p_token);
begin
  delete from ot.assignments where staff_id=p_staff and not (product_id = any(coalesce(p_products,'{}')));
  insert into ot.assignments(staff_id,product_id,target,sys_qty)
    select p_staff, p.id, p.base_target, p.base_target+2 from ot.products p where p.id = any(coalesce(p_products,'{}'))
  on conflict do nothing;
end $$;

-- Manager: add or edit a product. p = {"id":"P12","name":"...","c":0,"price":1,"t":1,"active":true}
create or replace function public.ot_save_product(p_token text, p jsonb) returns text
language plpgsql security definer set search_path = ot as $$
declare m ot.staff := ot.mgr(p_token); pid text := upper(trim(coalesce(p->>'id','')));
begin
  if pid = '' then raise exception 'Product code is needed'; end if;
  insert into ot.products(id,name,cat,price,base_target,active,sort)
    values (pid, p->>'name', coalesce((p->>'c')::int,0), coalesce((p->>'price')::numeric,0), coalesce((p->>'t')::int,1), coalesce((p->>'active')::boolean,true),
            (select coalesce(max(sort),0)+1 from ot.products))
  on conflict (id) do update set name=coalesce(excluded.name, ot.products.name), cat=excluded.cat, price=excluded.price,
     base_target=excluded.base_target, active=excluded.active;
  return pid;
end $$;

create or replace function public.ot_save_store(p_token text, p jsonb) returns text
language plpgsql security definer set search_path = ot as $$
declare m ot.staff := ot.mgr(p_token); sid text := upper(trim(coalesce(p->>'id','')));
begin
  if sid = '' then raise exception 'Store code is needed'; end if;
  insert into ot.stores(id,name,city,active,sort) values (sid, p->>'name', coalesce(p->>'city',''), coalesce((p->>'active')::boolean,true),
     (select coalesce(max(sort),0)+1 from ot.stores))
  on conflict (id) do update set name=coalesce(excluded.name, ot.stores.name), city=excluded.city, active=excluded.active;
  return sid;
end $$;

-- Phone notifications: save this device's push subscription
create or replace function public.ot_save_push(p_token text, p_sub jsonb) returns void
language plpgsql security definer set search_path = ot as $$
declare s ot.staff := ot.who(p_token,'app');
begin
  if p_sub->>'endpoint' is null then raise exception 'Bad subscription'; end if;
  insert into ot.push_subs(endpoint,staff_id,sub) values (p_sub->>'endpoint', s.id, p_sub)
  on conflict (endpoint) do update set staff_id=s.id, sub=excluded.sub, created=now();
end $$;

-- ------------------------------------------------------------
-- Apple Watch (Shortcuts) API: uses a separate long-life watch key
-- ------------------------------------------------------------
create or replace function public.ot_watch_key(p_token text) returns text
language plpgsql security definer set search_path = ot, extensions as $$
declare s ot.staff := ot.who(p_token,'app'); tok text := 'w' || encode(gen_random_bytes(20),'hex');
begin
  delete from ot.sessions where staff_id=s.id and kind='watch';
  insert into ot.sessions(token_hash,staff_id,kind,expires) values (ot.th(tok), s.id, 'watch', now() + interval '3 years');
  return tok;
end $$;

create or replace function public.watch_today(p_token text) returns text
language plpgsql security definer set search_path = ot as $$
declare s ot.staff := ot.who(p_token); d date := ot.today(); u int; t int; st text; sent int; tot int;
begin
  if s.role = 'manager' then
    select coalesce(sum(l.sold),0) into u from ot.logs l join ot.day_status x on x.staff_id=l.staff_id and x.day=l.day
      where l.day=d and x.status in ('submitted','approved');
    select coalesce(sum(a.target),0) into t from ot.assignments a join ot.staff p on p.id=a.staff_id where p.active and p.role='promoter';
    select count(*) filter (where x.status in ('submitted','approved')), count(*) into sent, tot
      from ot.staff p left join ot.day_status x on x.staff_id=p.id and x.day=d where p.active and p.role='promoter';
    return format('Team today: %s of %s sold (%s%%). %s of %s promoters sent. %s waiting for approval.',
      u, t, case when t>0 then round(u*100.0/t) else 0 end, sent, tot,
      (select count(*) from ot.day_status where day=d and status='submitted'));
  end if;
  select coalesce(sum(coalesce(l.sold,0)),0), coalesce(sum(a.target),0) into u, t
    from ot.assignments a left join ot.logs l on l.staff_id=a.staff_id and l.product_id=a.product_id and l.day=d where a.staff_id=s.id;
  select status into st from ot.day_status where staff_id=s.id and day=d;
  return format('%s: %s of %s sold today (%s%%). %s', split_part(s.name,' ',1), u, t,
    case when t>0 then round(u*100.0/t) else 0 end,
    case coalesce(st,'none') when 'approved' then 'Approved.' when 'submitted' then 'Sent to manager.' else 'Not sent yet.' end);
end $$;

create or replace function public.watch_products(p_token text) returns text
language plpgsql security definer set search_path = ot as $$
declare s ot.staff := ot.who(p_token);
begin
  return (select string_agg(p.name, E'\n' order by p.sort, p.id) from ot.assignments a join ot.products p on p.id=a.product_id where a.staff_id=s.id);
end $$;

create or replace function public.watch_add(p_token text, p_item text, p_n int default 1) returns text
language plpgsql security definer set search_path = ot as $$
declare s ot.staff := ot.who(p_token); d date := ot.today(); pid text; nm text; n int; st text;
begin
  select p.id, p.name into pid, nm from ot.assignments a join ot.products p on p.id=a.product_id
   where a.staff_id=s.id and (upper(p.id)=upper(trim(p_item)) or lower(p.name)=lower(trim(p_item)))
   limit 1;
  if pid is null then return 'That product is not in your list.'; end if;
  select status into st from ot.day_status where staff_id=s.id and day=d;
  if st = 'approved' then return 'Today is already approved, so it cannot change.'; end if;
  insert into ot.logs(staff_id,product_id,day,target,sys_qty,sold)
    select s.id,a.product_id,d,a.target,a.sys_qty,0 from ot.assignments a where a.staff_id=s.id on conflict do nothing;
  update ot.logs set sold = greatest(0, sold + coalesce(p_n,1)), updated_at=now()
   where staff_id=s.id and product_id=pid and day=d returning sold into n;
  insert into ot.day_status(staff_id,day,status,updated_at) values (s.id,d,'draft',now())
  on conflict (staff_id,day) do update set updated_at=now();
  return format('%s: %s sold today. Open the app to send.', nm, n);
end $$;

-- ------------------------------------------------------------
-- Delete, clear sales and promotions (same as update-2.sql)
-- ------------------------------------------------------------
-- Promotions
create table if not exists ot.promos(
  id bigint generated always as identity primary key,
  name text not null,
  descr text not null default '',
  start_day date not null,
  end_day date not null,
  products text[] not null default '{}',
  stores text[] not null default '{}',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (end_day >= start_day)
);
alter table ot.promos enable row level security;

-- Tells every open app to reload after something is deleted or changed
create or replace function ot.bump(p_reset boolean) returns void
language plpgsql security definer set search_path = ot as $$
begin
  insert into ot.secrets(k,v) values ('meta_at', clock_timestamp()::text) on conflict (k) do update set v = excluded.v;
  if p_reset then
    insert into ot.secrets(k,v) values ('data_reset', clock_timestamp()::text) on conflict (k) do update set v = excluded.v;
  end if;
end $$;

-- The signed-in manager's own PIN, asked before bulk deletes and wipes
create or replace function ot.check_mgr_pin(m ot.staff, p text) returns void
language plpgsql security definer set search_path = ot, extensions as $$
begin
  if m.pin_hash <> crypt(coalesce(p,''), m.pin_hash) then raise exception 'Your PIN is wrong'; end if;
end $$;

create or replace function public.ot_boot(p_token text) returns jsonb
language plpgsql security definer set search_path = ot as $$
declare s ot.staff := ot.who(p_token,'app');
begin
  return jsonb_build_object(
    'me', ot.staff_json(s),
    'today', ot.today(),
    'now', now(),
    'meta', (select v from ot.secrets where k='meta_at'),
    'stores', (select coalesce(jsonb_agg(jsonb_build_object('id',id,'name',name,'city',city,'active',active) order by sort,id),'[]') from ot.stores),
    'products', (select coalesce(jsonb_agg(jsonb_build_object('id',id,'name',name,'c',cat,'price',price,'t',base_target,'active',active) order by sort,id),'[]') from ot.products),
    'staff', case when s.role='manager'
       then (select coalesce(jsonb_agg(ot.staff_json(x) order by x.role desc, x.id),'[]') from ot.staff x)
       else jsonb_build_array(ot.staff_json(s)) end,
    'promos', case when s.role='manager'
       then (select coalesce(jsonb_agg(jsonb_build_object('id',id,'name',name,'descr',descr,'from',start_day,'to',end_day,'products',products,'stores',stores) order by start_day desc, id desc),'[]') from ot.promos)
       else '[]'::jsonb end);
end $$;

create or replace function public.ot_sync(p_token text, p_since timestamptz default null) returns jsonb
language plpgsql security definer set search_path = ot as $$
declare s ot.staff := ot.who(p_token,'app'); y date := date_trunc('year', ot.today())::date; t0 timestamptz := now();
begin
  return jsonb_build_object('now', t0, 'today', ot.today(),
    'reset', (select v from ot.secrets where k='data_reset'),
    'meta', (select v from ot.secrets where k='meta_at'),
    'rows', (select coalesce(jsonb_agg(jsonb_build_array(l.staff_id,l.product_id,l.day,l.target,l.sys_qty,l.sold)),'[]')
             from ot.logs l where l.day >= y and (p_since is null or l.updated_at > p_since)
              and (s.role='manager' or l.staff_id=s.id)),
    'st', (select coalesce(jsonb_agg(jsonb_build_array(d.staff_id,d.day,d.status,d.sent_at)),'[]')
             from ot.day_status d where d.day >= y and (p_since is null or d.updated_at > p_since)
              and (s.role='manager' or d.staff_id=s.id)));
end $$;

-- Delete people for good, with all their sales, targets and products. PIN needed for more than one.
create or replace function public.ot_delete_staff(p_token text, p_ids text[], p_pin text default null) returns int
language plpgsql security definer set search_path = ot as $$
declare m ot.staff := ot.mgr(p_token); n int;
begin
  if coalesce(array_length(p_ids,1),0) = 0 then return 0; end if;
  if m.id = any(p_ids) then raise exception 'You cannot delete your own account'; end if;
  if array_length(p_ids,1) > 1 then perform ot.check_mgr_pin(m, p_pin); end if;
  delete from ot.staff where id = any(p_ids);
  get diagnostics n = row_count;
  perform ot.bump(true);
  return n;
end $$;

-- Delete stores. If people still work there, pass p_move_to to move them first.
create or replace function public.ot_delete_stores(p_token text, p_ids text[], p_pin text default null, p_move_to text default null) returns int
language plpgsql security definer set search_path = ot as $$
declare m ot.staff := ot.mgr(p_token); n int;
begin
  if coalesce(array_length(p_ids,1),0) = 0 then return 0; end if;
  if array_length(p_ids,1) > 1 then perform ot.check_mgr_pin(m, p_pin); end if;
  if exists(select 1 from ot.staff where store_id = any(p_ids)) then
    if p_move_to is null then raise exception 'Move the people in this store to another store first'; end if;
    if p_move_to = any(p_ids) or not exists(select 1 from ot.stores where id = p_move_to) then
      raise exception 'Pick another store to move the people to'; end if;
    update ot.staff set store_id = p_move_to where store_id = any(p_ids);
  end if;
  delete from ot.stores where id = any(p_ids);
  get diagnostics n = row_count;
  update ot.promos set stores = array(select x from unnest(stores) x where not (x = any(p_ids))), updated_at = now()
   where stores && p_ids;
  perform ot.bump(true);
  return n;
end $$;

-- Delete products for good, with their sales and assignments. PIN needed for more than one.
create or replace function public.ot_delete_products(p_token text, p_ids text[], p_pin text default null) returns int
language plpgsql security definer set search_path = ot as $$
declare m ot.staff := ot.mgr(p_token); n int;
begin
  if coalesce(array_length(p_ids,1),0) = 0 then return 0; end if;
  if array_length(p_ids,1) > 1 then perform ot.check_mgr_pin(m, p_pin); end if;
  delete from ot.products where id = any(p_ids);
  get diagnostics n = row_count;
  update ot.promos set products = array(select x from unnest(products) x where not (x = any(p_ids))), updated_at = now()
   where products && p_ids;
  perform ot.bump(true);
  return n;
end $$;

-- Wipe sales between two dates (either can be empty for "from the start" or "to the end"). People, stores and products stay.
create or replace function public.ot_clear_sales(p_token text, p_from date, p_to date, p_pin text) returns int
language plpgsql security definer set search_path = ot as $$
declare m ot.staff := ot.mgr(p_token); n int;
begin
  perform ot.check_mgr_pin(m, p_pin);
  if p_from is not null and p_to is not null and p_to < p_from then raise exception 'The end date is before the start date'; end if;
  delete from ot.logs where (p_from is null or day >= p_from) and (p_to is null or day <= p_to);
  get diagnostics n = row_count;
  delete from ot.day_status where (p_from is null or day >= p_from) and (p_to is null or day <= p_to);
  perform ot.bump(true);
  return n;
end $$;

-- Promotions: add or edit. p = {"id":null,"name":"..","descr":"..","from":"2026-12-01","to":"2026-12-15","products":[],"stores":[]}
create or replace function public.ot_save_promo(p_token text, p jsonb) returns bigint
language plpgsql security definer set search_path = ot as $$
declare m ot.staff := ot.mgr(p_token); pid bigint := nullif(p->>'id','')::bigint;
  nm text := trim(coalesce(p->>'name','')); f date := (p->>'from')::date; t date := (p->>'to')::date;
  pr text[] := coalesce(array(select jsonb_array_elements_text(coalesce(p->'products','[]'::jsonb))),'{}');
  st text[] := coalesce(array(select jsonb_array_elements_text(coalesce(p->'stores','[]'::jsonb))),'{}');
begin
  if nm = '' then raise exception 'Give the promotion a name'; end if;
  if f is null or t is null then raise exception 'Pick a start and end date'; end if;
  if t < f then raise exception 'The end date is before the start date'; end if;
  if pid is null then
    insert into ot.promos(name,descr,start_day,end_day,products,stores)
      values (nm, coalesce(p->>'descr',''), f, t, pr, st) returning id into pid;
  else
    update ot.promos set name=nm, descr=coalesce(p->>'descr',''), start_day=f, end_day=t, products=pr, stores=st, updated_at=now() where id=pid;
    if not found then raise exception 'That promotion no longer exists'; end if;
  end if;
  perform ot.bump(false);
  return pid;
end $$;

create or replace function public.ot_delete_promos(p_token text, p_ids bigint[], p_pin text default null) returns int
language plpgsql security definer set search_path = ot as $$
declare m ot.staff := ot.mgr(p_token); n int;
begin
  if coalesce(array_length(p_ids,1),0) = 0 then return 0; end if;
  if array_length(p_ids,1) > 1 then perform ot.check_mgr_pin(m, p_pin); end if;
  delete from ot.promos where id = any(p_ids);
  get diagnostics n = row_count;
  perform ot.bump(false);
  return n;
end $$;

-- Only the functions above are open to the apps.
revoke execute on all functions in schema ot from public;
do $$ declare f text; begin
  for f in select p.oid::regprocedure::text from pg_proc p join pg_namespace n on n.oid=p.pronamespace
            where n.nspname='public' and (p.proname like 'ot\_%' or p.proname like 'watch\_%') loop
    execute format('revoke execute on function %s from public', f);
    begin execute format('grant execute on function %s to anon, authenticated', f);
    exception when undefined_object then execute format('grant execute on function %s to public', f); end;
  end loop;
end $$;

-- ------------------------------------------------------------
-- Starting data: stores, products and one manager (ID MGR-01, PIN 1234, asks for a new PIN at first sign-in)
-- ------------------------------------------------------------
insert into ot.stores(id,name,city,sort) values
 ('LHR-PKG','Packages Mall','Lahore',1),('LHR-EMP','Emporium Mall','Lahore',2),
 ('KHI-DOL','Dolmen Mall Clifton','Karachi',3),('KHI-LUC','Lucky One Mall','Karachi',4),
 ('ISB-CEN','Centaurus Mall','Islamabad',5),('MUL-MOM','Mall of Multan','Multan',6)
on conflict do nothing;

insert into ot.products(id,name,cat,price,base_target,sort) values
 ('P01','Galaxy S26 Ultra 12/512GB',0,469999,1,1),('P02','Galaxy S26+ 12/256GB',0,339999,1,2),('P03','Galaxy S26 12/256GB',0,279999,2,3),
 ('P04','Galaxy Z Fold7 12/512GB',0,589999,1,4),('P05','Galaxy Z Flip7 12/256GB',0,369999,1,5),('P06','Galaxy Z Flip7 FE 8/256GB',0,259999,1,6),
 ('P07','Galaxy S25 FE 8/256GB',0,179999,2,7),('P08','Galaxy A57 5G 8/256GB',0,134999,3,8),('P09','Galaxy A37 5G 8/256GB',0,99999,3,9),
 ('P10','Galaxy A17 8/128GB',0,54999,4,10),('P11','Galaxy A07 4/64GB',0,29999,5,11),
 ('T01','Galaxy Tab S11 Ultra 12/256GB',1,379999,1,12),('T02','Galaxy Tab S11 12/128GB',1,259999,1,13),('T03','Galaxy Tab S10 FE 8/128GB',1,139999,1,14),('T04','Galaxy Tab A11 4/64GB',1,49999,2,15),
 ('W01','Galaxy Watch8 Classic 46mm',2,129999,1,16),('W02','Galaxy Watch8 44mm',2,89999,2,17),('W03','Galaxy Watch Ultra 47mm',2,159999,1,18),
 ('W04','Galaxy Buds3 Pro',2,59999,2,19),('W05','Galaxy Buds3 FE',2,27999,3,20),('W06','Galaxy Fit3',2,14999,3,21),
 ('V01','Neo QLED 8K 75 inch',3,1499999,1,22),('V02','Neo QLED 4K 65 inch',3,649999,1,23),('V03','OLED S90F 65 inch',3,579999,1,24),
 ('V04','The Frame 55 inch',3,329999,1,25),('V05','QLED Q7F 55 inch',3,219999,1,26),('V06','Crystal UHD 55 inch',3,154999,2,27),('V07','Soundbar Q800F',3,179999,1,28),
 ('A01','Bespoke AI Side-by-Side Fridge 23 cu ft',4,589999,1,29),('A02','Twin Cooling Plus Fridge 14 cu ft',4,189999,1,30),
 ('A03','Bespoke AI Front Load Washer 9 kg',4,239999,1,31),('A04','Top Load Washer 11 kg',4,129999,1,32),
 ('A05','WindFree Inverter AC 1.5 ton',4,279999,2,33),('A06','Solo Microwave 23 L',4,32999,2,34),('A07','Bespoke Jet Vacuum',4,129999,1,35)
on conflict do nothing;

insert into ot.staff(id,name,role,store_id,pin_hash,must_change)
values ('MGR-01','Area Manager','manager','LHR-PKG',extensions.crypt('1234',extensions.gen_salt('bf',8)),true)
on conflict do nothing;

select 'Onetrace is set up. Sign in with ID MGR-01 and PIN 1234.' as result;
