# as-sunnah--- আস সুন্নাহ সংগঠন — Supabase schema (SQL Editor-এ একবারে চালান)
create table if not exists settings(k text primary key, v text not null);
insert into settings values('org_code','3582faq') on conflict do nothing;  -- চাইলে বদলান

create table if not exists profiles(
  id uuid primary key references auth.users on delete cascade,
  username text unique not null,
  name text not null,
  role text not null default 'member' check (role in ('member','asst','main')),
  perms jsonb not null default '{}',
  perms_at timestamptz,
  active boolean not null default true,
  ref text unique,
  referred_by text,
  created_at timestamptz not null default now());
create table if not exists prayer(
  uid uuid references profiles on delete cascade,
  day date, st int[] not null default '{0,0,0,0,0}',
  primary key(uid,day));
create table if not exists site_content(k text primary key, v jsonb not null, updated_at timestamptz default now());
create table if not exists audit(id bigserial primary key, at timestamptz default now(), actor uuid, actor_name text, action text, detail text);

alter table settings enable row level security;
alter table profiles enable row level security;
alter table prayer enable row level security;
alter table site_content enable row level security;
alter table audit enable row level security;

create or replace function public.aal2_ok() returns boolean language sql stable as
$$ select coalesce(auth.jwt()->>'aal','aal1')='aal2' $$;
create or replace function public.is_main() returns boolean language sql stable security definer set search_path=public as
$$ select exists(select 1 from profiles where id=auth.uid() and role='main' and active) $$;
create or replace function public.has_perm(p text) returns boolean language sql stable security definer set search_path=public as
$$ select exists(select 1 from profiles where id=auth.uid() and active and (
   (role='main' and public.aal2_ok()) or
   (role='asst' and perms_at is not null and perms_at<=now() and coalesce((perms->>p)::boolean,false)))) $$;
create or replace function public.log_a(act text, det text) returns void language sql security definer set search_path=public as
$$ insert into audit(actor,actor_name,action,detail)
   select auth.uid(),(select name||' (@'||username||')' from profiles where id=auth.uid()),act,det $$;
create or replace function public.require_main() returns void language plpgsql security definer set search_path=public as
$$ begin if not (public.is_main() and public.aal2_ok()) then raise exception 'অনুমতি নেই: প্রধান অ্যাডমিন ও অতিরিক্ত যাচাই প্রয়োজন'; end if; end $$;

-- নতুন সদস্য: সংগঠনের কোড সার্ভারে যাচাই হয়
create or replace function public.handle_new_user() returns trigger language plpgsql security definer set search_path=public as $$
declare u text:=lower(new.raw_user_meta_data->>'username'); n text:=new.raw_user_meta_data->>'name';
        o text:=new.raw_user_meta_data->>'org'; r text:=upper(coalesce(new.raw_user_meta_data->>'ref',''));
begin
  if o is distinct from (select v from settings where k='org_code') then raise exception 'org_code_invalid'; end if;
  if coalesce((select v from settings where k='reg_open'),'true')='false' then raise exception 'reg_closed'; end if;
  if u !~ '^[a-z0-9_]{3,20}$' or coalesce(trim(n),'')='' then raise exception 'invalid_input'; end if;
  if r<>'' and not exists(select 1 from profiles where ref=r) then raise exception 'ref_invalid'; end if;
  insert into profiles(id,username,name,ref,referred_by) values(new.id,u,trim(n),'AS'||upper(substr(md5(random()::text||clock_timestamp()::text),1,6)),nullif(r,''));
  return new;
end $$;
drop trigger if exists on_auth_user on auth.users;
create trigger on_auth_user after insert on auth.users for each row execute function public.handle_new_user();

-- অ্যাক্সেস নিয়ম (RLS)
drop policy if exists p_sel on profiles;   create policy p_sel on profiles for select using (id=auth.uid() or public.has_perm('members'));
drop policy if exists pr_sel on prayer;    create policy pr_sel on prayer for select using (uid=auth.uid() or public.has_perm('reports'));
drop policy if exists pr_ins on prayer;    create policy pr_ins on prayer for insert with check (uid=auth.uid());
drop policy if exists pr_upd on prayer;    create policy pr_upd on prayer for update using (uid=auth.uid()) with check (uid=auth.uid());
drop policy if exists sc_sel on site_content; create policy sc_sel on site_content for select using (true);
drop policy if exists au_sel on audit;     create policy au_sel on audit for select using (public.is_main() and public.aal2_ok());

-- অ্যাডমিন কাজ (শুধু এই ফাংশনের মাধ্যমেই ভূমিকা/অনুমতি বদলায়)
create or replace function public.admin_set_active(p_target uuid,p_val boolean) returns void language plpgsql security definer set search_path=public as $$
begin perform public.require_main();
  if exists(select 1 from profiles where id=p_target and role='main') then raise exception 'প্রধান অ্যাডমিনের অ্যাকাউন্ট বন্ধ করা যাবে না'; end if;
  update profiles set active=p_val where id=p_target;
  perform public.log_a(case when p_val then 'অ্যাকাউন্ট চালু' else 'অ্যাকাউন্ট বন্ধ' end,(select username from profiles where id=p_target));
end $$;
create or replace function public.admin_appoint(p_target uuid,p_perms jsonb) returns void language plpgsql security definer set search_path=public as $$
begin perform public.require_main();
  if (select count(*) from profiles where role='asst')>=5 then raise exception 'সর্বোচ্চ ৫ জন সহকারী অ্যাডমিন রাখা যাবে'; end if;
  update profiles set role='asst',perms=coalesce(p_perms,'{}'),perms_at=now()+interval '24 hours' where id=p_target and role='member' and active;
  if not found then raise exception 'সক্রিয় সদস্য পাওয়া যায়নি'; end if;
  perform public.log_a('অ্যাডমিন নিয়োগ (২৪ ঘণ্টা পর কার্যকর)',(select username from profiles where id=p_target)||' '||p_perms::text);
end $$;
create or replace function public.admin_update_perms(p_target uuid,p_perms jsonb,p_mode text) returns void language plpgsql security definer set search_path=public as $$
begin perform public.require_main();
  update profiles set
    perms=case when p_mode='update' then coalesce(p_perms,'{}') else perms end,
    perms_at=case p_mode when 'suspend' then 'infinity'::timestamptz when 'resume' then now() else perms_at end
  where id=p_target and role='asst';
  perform public.log_a('অনুমতি '||p_mode,(select username from profiles where id=p_target)||' '||coalesce(p_perms::text,''));
end $$;
create or replace function public.admin_revoke(p_target uuid) returns void language plpgsql security definer set search_path=public as $$
begin perform public.require_main();
  update profiles set role='member',perms='{}',perms_at=null where id=p_target and role='asst';
  perform public.log_a('অ্যাডমিন বাতিল (সাধারণ সদস্য)',(select username from profiles where id=p_target));
end $$;
create or replace function public.save_content(p_key text,p_val jsonb) returns void language plpgsql security definer set search_path=public as $$
begin
  if p_key not in ('hero','quote','footer','times','stats','notices','events','classes','library','ramadan','theme','images') then raise exception 'অবৈধ বিভাগ'; end if;
  if p_key='notices' then if not public.has_perm('notice') then raise exception 'নোটিশের অনুমতি নেই'; end if;
  else perform public.require_main(); end if;
  insert into site_content(k,v,updated_at) values(p_key,p_val,now()) on conflict(k) do update set v=excluded.v,updated_at=now();
  perform public.log_a('কনটেন্ট পরিবর্তন',p_key);
end $$;

-- ধাপ শেষে: সাইটে নিজের অ্যাকাউন্ট খুলে এই লাইনে নিজের ইউজারনেম বসিয়ে চালান (প্রধান অ্যাডমিন হওয়ার জন্য):
-- update profiles set role='main' where username='আপনার_ইউজারনেম';

-- সদস্য সংখ্যা (শুধু সংখ্যা, কারও নাম নয়) — পাবলিক সাইটে দেখানোর জন্য
create or replace function public.member_count() returns int language sql stable security definer set search_path=public as
$$ select count(*)::int from profiles where active $$;
grant execute on function public.member_count() to anon, authenticated;

-- সেটিংস: নিবন্ধন চালু/বন্ধ ও সংগঠনের কোড বদল (শুধু প্রধান অ্যাডমিন)
create or replace function public.admin_set_setting(p_k text,p_v text) returns void language plpgsql security definer set search_path=public as $$
begin perform public.require_main();
  if p_k not in ('org_code','reg_open') then raise exception 'অবৈধ সেটিং'; end if;
  insert into settings(k,v) values(p_k,p_v) on conflict(k) do update set v=excluded.v;
  perform public.log_a('সেটিং পরিবর্তন',p_k);
end $$;

-- পাসওয়ার্ড: অ্যাডমিন অস্থায়ী পাসওয়ার্ড দিলে সদস্যকে প্রথম লগইনে নিজের পাসওয়ার্ড বদলাতে হয়
alter table profiles add column if not exists must_change boolean not null default false;
create or replace function public.admin_reset_password(p_target uuid,p_temp text) returns void language plpgsql security definer set search_path=public,extensions as $$
begin perform public.require_main();
  if length(coalesce(p_temp,''))<8 then raise exception 'পাসওয়ার্ড কমপক্ষে ৮ অক্ষর'; end if;
  if exists(select 1 from profiles where id=p_target and role='main') then raise exception 'প্রধান অ্যাডমিনের পাসওয়ার্ড এখান থেকে বদলানো যাবে না'; end if;
  update auth.users set encrypted_password=crypt(p_temp,gen_salt('bf')),updated_at=now() where id=p_target;
  update profiles set must_change=true where id=p_target;
  perform public.log_a('অস্থায়ী পাসওয়ার্ড দেওয়া',(select username from profiles where id=p_target));
end $$;
create or replace function public.clear_must_change() returns void language sql security definer set search_path=public as
$$ update profiles set must_change=false where id=auth.uid() $$;
