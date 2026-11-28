-- ============================================================
-- File Drop: patch 2, file PINs
-- Run once in Supabase > SQL Editor, after patch1.sql.
-- ============================================================

create extension if not exists pgcrypto with schema extensions;

-- 1. PIN storage (hashed). The public key cannot read or write this table.
create table if not exists public.file_pins (
  path         text primary key,
  pin_hash     text not null,
  fails        int not null default 0,
  locked_until timestamptz,
  delete_until timestamptz
);
alter table public.file_pins enable row level security;
revoke all on public.file_pins from anon, authenticated;

-- 2. Set a PIN (called just before the file is uploaded; cannot change an existing one)
create or replace function public.set_file_pin(p_path text, p_pin text)
returns void language plpgsql security definer set search_path = public, extensions as $$
begin
  if p_pin is null or p_pin !~ '^[A-Za-z0-9]{4}$' then
    raise exception 'PIN must be exactly 4 letters or numbers';
  end if;
  if exists (select 1 from storage.objects where bucket_id = 'files' and name = p_path) then
    raise exception 'This file already exists';
  end if;
  insert into public.file_pins (path, pin_hash) values (p_path, crypt(p_pin, gen_salt('bf')));
end $$;

-- 3. Does this file have a PIN?
create or replace function public.file_has_pin(p_path text)
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.file_pins where path = p_path);
$$;

-- 4. Check a PIN. Returns 'ok', 'wrong' or 'locked'.
--    5 wrong tries lock that file for 5 minutes.
--    A correct PIN with p_delete = true allows deleting that file for 60 seconds.
create or replace function public.check_file_pin(p_path text, p_pin text, p_delete boolean default false)
returns text language plpgsql security definer set search_path = public, extensions as $$
declare r public.file_pins;
begin
  select * into r from public.file_pins where path = p_path for update;
  if not found then return 'ok'; end if;
  if r.locked_until > now() then return 'locked'; end if;

  if r.pin_hash = crypt(coalesce(p_pin, ''), r.pin_hash) then
    update public.file_pins
       set fails = 0, locked_until = null,
           delete_until = case when p_delete then now() + interval '60 seconds' else delete_until end
     where path = p_path;
    return 'ok';
  end if;

  update public.file_pins
     set fails = case when r.fails >= 4 then 0 else r.fails + 1 end,
         locked_until = case when r.fails >= 4 then now() + interval '5 minutes' end
   where path = p_path;
  return case when r.fails >= 4 then 'locked' else 'wrong' end;
end $$;

-- 5. Used by the delete policy: files without a PIN (older uploads) stay deletable
create or replace function public.can_delete_file(p_path text)
returns boolean language sql security definer set search_path = public as $$
  select not exists (
    select 1 from public.file_pins
     where path = p_path and (delete_until is null or delete_until < now())
  );
$$;

grant execute on function
  public.set_file_pin(text, text),
  public.file_has_pin(text),
  public.check_file_pin(text, text, boolean),
  public.can_delete_file(text)
to anon, authenticated;

-- 6. Replace the open delete policy with a PIN-protected one
drop policy if exists "public delete" on storage.objects;
create policy "public delete" on storage.objects for delete to anon, authenticated
  using (bucket_id = 'files' and public.can_delete_file(name));
