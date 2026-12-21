-- ============================================================
-- Onetrace update 2: delete and clear data, and promotions.
-- Paste all of this once in Supabase > SQL Editor and tap Run.
-- Safe to run again. It deletes nothing by itself.
-- ============================================================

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

-- Only these functions are open to the apps.
revoke execute on all functions in schema ot from public;
do $$ declare f text; begin
  for f in select p.oid::regprocedure::text from pg_proc p join pg_namespace n on n.oid=p.pronamespace
            where n.nspname='public' and (p.proname like 'ot\_%' or p.proname like 'watch\_%') loop
    execute format('revoke execute on function %s from public', f);
    begin execute format('grant execute on function %s to anon, authenticated', f);
    exception when undefined_object then execute format('grant execute on function %s to public', f); end;
  end loop;
end $$;

select 'Onetrace update 2 is done: delete, clear sales and promotions are ready.' as result;
