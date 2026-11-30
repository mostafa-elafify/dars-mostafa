create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  phone text unique not null,
  name text,
  is_admin boolean not null default false,
  created_at timestamptz default now()
);
create or replace function public.handle_new_user() returns trigger language plpgsql security definer set search_path=public as $$
begin
  insert into public.profiles(id, phone, name)
  values (new.id, split_part(new.email,'@',1), new.raw_user_meta_data->>'name');
  return new;
end $$;
create trigger on_auth_user_created after insert on auth.users for each row execute function public.handle_new_user();

create or replace function public.is_admin() returns boolean language sql stable security definer set search_path=public as $$
  select coalesce((select is_admin from public.profiles where id = auth.uid()), false)
$$;

create table public.videos (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  description text,
  price_egp int not null default 0,
  is_free boolean not null default false,
  path text not null unique,
  position int not null default 0,
  created_at timestamptz default now()
);
create table public.access (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  video_id uuid not null references public.videos(id) on delete cascade,
  status text not null default 'pending' check (status in ('pending','approved','rejected')),
  proof_path text,
  created_at timestamptz default now(),
  unique (user_id, video_id)
);
create table public.settings (key text primary key, value text);
insert into public.settings values ('vodafone',''),('instapay',''),('note','');

alter table public.profiles enable row level security;
alter table public.videos enable row level security;
alter table public.access enable row level security;
alter table public.settings enable row level security;

create policy p_sel on public.profiles for select to authenticated using (id = auth.uid() or public.is_admin());
create policy p_adm on public.profiles for update to authenticated using (public.is_admin()) with check (public.is_admin());
-- note: students cannot update their own profile (blocks self-promotion to admin)

create policy v_sel on public.videos for select using (true);
create policy v_ins on public.videos for insert to authenticated with check (public.is_admin());
create policy v_upd on public.videos for update to authenticated using (public.is_admin());
create policy v_del on public.videos for delete to authenticated using (public.is_admin());

create policy s_sel on public.settings for select using (true);
create policy s_upd on public.settings for update to authenticated using (public.is_admin());

create policy a_sel on public.access for select to authenticated using (user_id = auth.uid() or public.is_admin());
create policy a_ins on public.access for insert to authenticated with check (user_id = auth.uid() and status = 'pending');
create policy a_upd on public.access for update to authenticated using (public.is_admin()) with check (public.is_admin());
create policy a_del on public.access for delete to authenticated using (public.is_admin() or (user_id = auth.uid() and status <> 'approved'));

insert into storage.buckets (id, name, public) values ('videos','videos',false), ('proofs','proofs',false);

create policy st_video_sel on storage.objects for select using (
  bucket_id = 'videos' and (
    public.is_admin() or exists (
      select 1 from public.videos v where v.path = storage.objects.name and (
        v.is_free or exists (select 1 from public.access a where a.video_id = v.id and a.user_id = auth.uid() and a.status = 'approved')
      )
    )
  )
);
create policy st_video_ins on storage.objects for insert to authenticated with check (bucket_id='videos' and public.is_admin());
create policy st_video_upd on storage.objects for update to authenticated using (bucket_id='videos' and public.is_admin());
create policy st_video_del on storage.objects for delete to authenticated using (bucket_id='videos' and public.is_admin());

create policy st_proof_ins on storage.objects for insert to authenticated with check (bucket_id='proofs' and (storage.foldername(name))[1] = auth.uid()::text);
create policy st_proof_sel on storage.objects for select to authenticated using (bucket_id='proofs' and ((storage.foldername(name))[1] = auth.uid()::text or public.is_admin()));
create policy st_proof_del on storage.objects for delete to authenticated using (bucket_id='proofs' and public.is_admin());
