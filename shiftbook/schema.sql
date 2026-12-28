create table profiles(
  id uuid primary key references auth.users on delete cascade,
  full_name text not null,
  role text not null check (role in ('super','admin','chatter')),
  admin_id uuid references profiles,
  approved boolean not null default false,
  max_chatters int not null default 15,
  rate numeric not null default 0 check (rate>=0));
create table accounts(
  id uuid primary key default gen_random_uuid(),
  admin_id uuid not null default auth.uid() references profiles,
  platform text not null, number text not null, country text not null);
create table shifts(
  id uuid primary key default gen_random_uuid(),
  chatter_id uuid not null references profiles,
  admin_id uuid not null references profiles,
  account_id uuid not null references accounts,
  started_at timestamptz not null default now(), ended_at timestamptz,
  start_count int not null check (start_count>=0), end_count int, reset_total int,
  start_shot text not null, end_shot text,
  messages int, rate numeric, paid boolean not null default false);
create unique index one_open_per_chatter on shifts(chatter_id) where ended_at is null;
create unique index one_open_per_account on shifts(account_id) where ended_at is null;

create function new_user() returns trigger language plpgsql security definer set search_path=public as $$
declare r text := new.raw_user_meta_data->>'role'; a uuid;
begin
  if r='chatter' then
    select id into a from profiles where id=(new.raw_user_meta_data->>'admin_code')::uuid and role='admin';
    if a is null then raise exception 'Invalid admin code'; end if;
  else r:='admin'; end if;
  insert into profiles(id,full_name,role,admin_id)
  values(new.id,coalesce(new.raw_user_meta_data->>'full_name',new.email),r,a);
  return new;
end $$;
create trigger on_signup after insert on auth.users for each row execute function new_user();

create function my_role() returns text language sql stable security definer set search_path=public as $$
  select p.role from profiles p left join profiles a on a.id=p.admin_id
  where p.id=auth.uid() and (p.role='super' or p.approved) and (p.role<>'chatter' or a.approved) $$;
create function my_admin() returns uuid language sql stable security definer set search_path=public as $$
  select admin_id from profiles where id=auth.uid() $$;

alter table profiles enable row level security;
alter table accounts enable row level security;
alter table shifts enable row level security;
create policy p_read on profiles for select using (id=auth.uid() or admin_id=auth.uid() or my_role()='super');
create policy a_read on accounts for select using ((my_role()='admin' and admin_id=auth.uid()) or (my_role()='chatter' and admin_id=my_admin()));
create policy a_add on accounts for insert with check (my_role()='admin' and admin_id=auth.uid());
create policy s_read on shifts for select using (chatter_id=auth.uid() or (my_role()='admin' and admin_id=auth.uid()) or my_role()='super');

create function set_user(target uuid, ok boolean, new_rate numeric, new_max int) returns void language plpgsql security definer set search_path=public as $$
declare t profiles;
begin
  select * into t from profiles where id=target;
  if my_role()='super' and t.role='admin' then
    update profiles set approved=ok, max_chatters=new_max where id=target;
  elsif my_role()='admin' and t.admin_id=auth.uid() then
    perform 1 from profiles where id=auth.uid() for update;
    if ok and not t.approved and (select count(*) from profiles where admin_id=auth.uid() and approved)
       >= (select max_chatters from profiles where id=auth.uid()) then raise exception 'Chatter limit reached'; end if;
    update profiles set approved=ok, rate=new_rate where id=target;
  else raise exception 'Not allowed'; end if;
end $$;

create function start_shift(acc uuid, cnt int, shot text) returns void language plpgsql security definer set search_path=public as $$
begin
  if my_role() is distinct from 'chatter' or shot not like auth.uid()||'/%'
     or not exists(select 1 from accounts where id=acc and admin_id=my_admin()) then raise exception 'Not allowed'; end if;
  insert into shifts(chatter_id,admin_id,account_id,start_count,start_shot) values(auth.uid(),my_admin(),acc,cnt,shot);
end $$;

create function end_shift(cnt int, shot text, reset int default null) returns void language plpgsql security definer set search_path=public as $$
declare s shifts; m int;
begin
  select * into s from shifts where chatter_id=auth.uid() and ended_at is null for update;
  if s.id is null or my_role() is distinct from 'chatter' or shot not like auth.uid()||'/%' then raise exception 'No open shift'; end if;
  if reset < s.start_count then raise exception 'Old week total is below your start count'; end if;
  m := coalesce(reset,0) + cnt - s.start_count;
  if cnt<0 or m<0 then raise exception 'Check your counts'; end if;
  update shifts set ended_at=now(), end_count=cnt, end_shot=shot, reset_total=reset, messages=m,
    rate=(select rate from profiles where id=auth.uid()) where id=s.id;
end $$;

create function mark_paid(ids uuid[]) returns void language sql security definer set search_path=public as $$
  update shifts set paid=true where id=any(ids) and admin_id=auth.uid() and ended_at is not null and my_role()='admin' $$;
create function cancel_shift(sid uuid) returns void language sql security definer set search_path=public as $$
  delete from shifts where id=sid and admin_id=auth.uid() and ended_at is null and my_role()='admin' $$;

insert into storage.buckets(id,name,public) values('shots','shots',false);
create policy shot_add on storage.objects for insert to authenticated
  with check (bucket_id='shots' and (storage.foldername(name))[1]=auth.uid()::text);
create policy shot_read on storage.objects for select to authenticated using (bucket_id='shots' and (
  (storage.foldername(name))[1]=auth.uid()::text or public.my_role()='super'
  or exists(select 1 from public.profiles p where p.id::text=(storage.foldername(name))[1] and p.admin_id=auth.uid() and public.my_role()='admin')));
