-- ============================================================
-- File Drop: patch 3, link PINs
-- Run once in Supabase > SQL Editor, after patch2.sql.
-- ============================================================

-- 1. PIN storage for links (hashed). The public key cannot read or write this table.
create table if not exists public.link_pins (
  link_id      bigint primary key references public.links(id) on delete cascade,
  pin_hash     text not null,
  fails        int not null default 0,
  locked_until timestamptz
);
alter table public.link_pins enable row level security;
revoke all on public.link_pins from anon, authenticated;

-- 2. Save a link together with its PIN
create or replace function public.add_link(p_url text, p_title text, p_pin text)
returns void language plpgsql security definer set search_path = public, extensions as $$
declare new_id bigint;
begin
  if p_pin is null or p_pin !~ '^[A-Za-z0-9]{4}$' then
    raise exception 'PIN must be exactly 4 letters or numbers';
  end if;
  insert into public.links (url, title) values (p_url, p_title) returning id into new_id;
  insert into public.link_pins (link_id, pin_hash) values (new_id, crypt(p_pin, gen_salt('bf')));
end $$;

-- 3. Does this link have a PIN?
create or replace function public.link_has_pin(p_id bigint)
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.link_pins where link_id = p_id);
$$;

-- 4. Delete a link. Returns 'ok', 'wrong' or 'locked'.
--    5 wrong tries lock that link for 5 minutes. Older links without a PIN delete directly.
create or replace function public.delete_link(p_id bigint, p_pin text default null)
returns text language plpgsql security definer set search_path = public, extensions as $$
declare r public.link_pins;
begin
  select * into r from public.link_pins where link_id = p_id for update;
  if found then
    if r.locked_until > now() then return 'locked'; end if;
    if r.pin_hash <> crypt(coalesce(p_pin, ''), r.pin_hash) then
      update public.link_pins
         set fails = case when r.fails >= 4 then 0 else r.fails + 1 end,
             locked_until = case when r.fails >= 4 then now() + interval '5 minutes' end
       where link_id = p_id;
      return case when r.fails >= 4 then 'locked' else 'wrong' end;
    end if;
  end if;
  delete from public.links where id = p_id;
  return 'ok';
end $$;

grant execute on function
  public.add_link(text, text, text),
  public.link_has_pin(bigint),
  public.delete_link(bigint, text)
to anon, authenticated;

-- 5. Links can now only be added or deleted through the functions above
drop policy if exists "public add links"    on public.links;
drop policy if exists "public delete links" on public.links;
revoke insert, delete on public.links from anon, authenticated;
