-- ============================================================
-- Onetrace OPTIONAL sample data: 14 sample promoters and sales from 1 January to yesterday,
-- so the dashboards have something to show while you try the app.
-- Run it after setup.sql. Every sample promoter's PIN is 1234.
-- To remove it later, run sample-data-remove.sql.
-- ============================================================
do $$
declare
  r record; i int := 0; y date := date_trunc('year',(now() at time zone 'Asia/Karachi')::date)::date;
  t date := (now() at time zone 'Asia/Karachi')::date;
begin
  for r in select * from (values
    ('Ayesha Khan','LHR-PKG','{P01,P03,P05,P08,P09,P10}'),
    ('Usman Tariq','LHR-PKG','{V02,V03,V05,V06,A01,A05}'),
    ('Kamran Shah','LHR-PKG','{T01,T02,T03,T04,W04}'),
    ('Hira Saleem','LHR-EMP','{P02,P03,P04,P07,P08,P11}'),
    ('Bilal Ahmed','LHR-EMP','{T01,T03,W02,W04,W05,W06}'),
    ('Sana Raza','KHI-DOL','{P01,P02,P04,P06,P08,P10}'),
    ('Faraz Siddiqui','KHI-DOL','{V01,V02,V04,V05,V07}'),
    ('Mahnoor Ali','KHI-DOL','{W01,W02,W03,W04,T02,T04}'),
    ('Hamza Qureshi','KHI-LUC','{P03,P05,P07,P09,P10,P11}'),
    ('Zainab Malik','KHI-LUC','{A02,A03,A04,A05,A06,A07}'),
    ('Ali Hassan','ISB-CEN','{P01,P03,P04,P08,P09}'),
    ('Iqra Javed','ISB-CEN','{V03,V05,V06,W02,W04}'),
    ('Danish Iqbal','MUL-MOM','{P07,P08,P09,P10,P11}'),
    ('Rabia Nawaz','MUL-MOM','{A01,A02,A04,A05,A06}')) v(name,store,prods)
  loop
    i := i + 1;
    insert into ot.staff(id,name,role,store_id,pin_hash,since)
      values ('EMP-'||(1040+i), r.name, 'promoter', r.store, extensions.crypt('1234', extensions.gen_salt('bf',8)), y)
    on conflict (id) do nothing;
    insert into ot.assignments(staff_id,product_id,target,sys_qty)
      select 'EMP-'||(1040+i), p.id,
        greatest(1, round(p.base_target * case r.store when 'KHI-DOL' then 1.25 when 'LHR-PKG' then 1.2 when 'LHR-EMP' then 1.1 when 'ISB-CEN' then 1.05 when 'MUL-MOM' then .8 else 1 end)),
        greatest(1, round(p.base_target * 1.2)) + 2
      from ot.products p where p.id = any(r.prods::text[])
    on conflict do nothing;
  end loop;

  -- history: each promoter has a "skill", days follow season and weekends
  insert into ot.logs(staff_id,product_id,day,target,sys_qty,sold,updated_at)
  select a.staff_id, a.product_id, d::date, a.target,
         a.target + 1 + floor(random()*3)::int,
         greatest(0, round(a.target * sk.k
            * (array[.95,.97,1.16,1.06,.97,1,1.02,.98,1,1.04,1.18,1.12])[extract(month from d)::int]
            * case extract(dow from d) when 0 then 1.28 when 6 then 1.28 when 5 then .9 else 1 end
            * (.5 + random())))::int,
         now()
  from ot.assignments a
  join ot.staff s on s.id = a.staff_id and s.id like 'EMP-10%'
  join lateral (select .66 + (abs(hashtext(s.id)) % 1000) / 1000.0 * .42 as k) sk on true
  cross join generate_series(y, t - 1, interval '1 day') d
  on conflict do nothing;

  insert into ot.day_status(staff_id,day,status,sent_at,approved_by)
  select s.id, d::date, 'approved', ((d::date + time '21:00') at time zone 'Asia/Karachi'), 'MGR-01'
  from ot.staff s cross join generate_series(y, t - 1, interval '1 day') d
  where s.id like 'EMP-10%'
  on conflict do nothing;
end $$;

select 'Sample data added: 14 promoters (EMP-1041 to EMP-1054, PIN 1234) with history up to yesterday.' as result;
