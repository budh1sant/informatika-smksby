-- =====================================================================
-- MGMP Informatika SMK Surabaya — skema database Supabase
-- Cara pakai: Supabase Dashboard > SQL Editor > New query >
-- tempel seluruh isi file ini > Run. Aman dijalankan ulang.
--
-- KEAMANAN: Row Level Security (RLS) aktif di semua tabel.
-- Pengunjung hanya bisa MEMBACA konten publik. Data anggota
-- (email, WA, NIP) TIDAK bisa dibaca publik. Hanya akun berperan
-- admin yang bisa mengubah konten lewat Panel Pengelola.
-- =====================================================================

create extension if not exists pgcrypto;

-- ---------- Tabel ----------
create table if not exists public.sby_settings (
  key text primary key,
  value text not null default ''
);

create table if not exists public.sby_programs (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  description text not null default '',
  icon text not null default 'sparkles',
  sort int not null default 0,
  created_at timestamptz not null default now()
);

create table if not exists public.sby_events (
  id uuid primary key default gen_random_uuid(),
  kind text not null default 'kegiatan' check (kind in ('kegiatan','berita')),
  title text not null,
  category text not null default '',
  date date,
  time text not null default '',
  location text not null default '',
  description text not null default '',
  cover_url text not null default '',
  registration_open boolean not null default true,
  quota int not null default 0,
  created_at timestamptz not null default now()
);

create table if not exists public.sby_materials (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  category text not null default 'Modul Ajar',
  level text not null default '',
  description text not null default '',
  url text not null default '',
  file_name text not null default '',
  created_at timestamptz not null default now()
);

create table if not exists public.sby_gallery (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  caption text not null default '',
  image_url text not null default '',
  created_at timestamptz not null default now()
);

-- Slider gambar beranda: foto diunggah admin ke bucket sby-media.
create table if not exists public.sby_slides (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  caption text not null default '',
  date date,
  image_url text not null default '',
  sort int not null default 0,
  is_active boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.sby_videos (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  youtube_id text not null,
  description text not null default '',
  date date,
  created_at timestamptz not null default now()
);

-- Profil anggota, terhubung ke akun login Supabase Auth.
create table if not exists public.sby_profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text not null default '',
  name text not null default '',
  school text not null default '',
  city text not null default '',
  phone text not null default '',
  nip text not null default '',
  role text not null default 'member' check (role in ('member','admin')),
  status text not null default 'pending' check (status in ('pending','approved','rejected')),
  created_at timestamptz not null default now()
);

create table if not exists public.sby_registrations (
  id uuid primary key default gen_random_uuid(),
  event_id uuid not null references public.sby_events(id) on delete cascade,
  member_id uuid not null references public.sby_profiles(id) on delete cascade,
  status text not null default 'terdaftar' check (status in ('terdaftar','hadir','tidak_hadir')),
  certificate_no text,
  certificate_issued_at timestamptz,
  created_at timestamptz not null default now(),
  unique (event_id, member_id)
);

create table if not exists public.sby_messages (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(name) between 1 and 100),
  email text not null default '' check (char_length(email) <= 120),
  message text not null check (char_length(message) between 1 and 2000),
  is_read boolean not null default false,
  created_at timestamptz not null default now()
);

-- ---------- Fungsi bantu ----------
create or replace function public.sby_is_admin()
returns boolean language sql security definer set search_path = public stable as $$
  select exists (select 1 from public.sby_profiles where id = auth.uid() and role = 'admin');
$$;

create or replace function public.sby_is_approved_member()
returns boolean language sql security definer set search_path = public stable as $$
  select exists (select 1 from public.sby_profiles where id = auth.uid() and status = 'approved');
$$;

create or replace function public.sby_event_has_quota(p_event uuid)
returns boolean language sql security definer set search_path = public stable as $$
  select coalesce((select quota = 0 or (select count(*) from public.sby_registrations r where r.event_id = p_event) < quota
                   from public.sby_events where id = p_event), false);
$$;

-- Statistik publik: hanya angka, tanpa data pribadi anggota.
create or replace function public.sby_get_public_stats()
returns table (members bigint, events bigint, materials bigint, certificates bigint)
language sql security definer set search_path = public stable as $$
  select
    (select count(*) from public.sby_profiles where status = 'approved'),
    (select count(*) from public.sby_events where kind = 'kegiatan'),
    (select count(*) from public.sby_materials),
    (select count(*) from public.sby_registrations where certificate_no is not null);
$$;

create or replace function public.sby_get_registration_counts()
returns table (event_id uuid, registered bigint)
language sql security definer set search_path = public stable as $$
  select r.event_id, count(*) from public.sby_registrations r group by r.event_id;
$$;

revoke all on function public.sby_get_public_stats() from public;
revoke all on function public.sby_get_registration_counts() from public;
grant execute on function public.sby_get_public_stats() to anon, authenticated;
grant execute on function public.sby_get_registration_counts() to anon, authenticated;

-- Profil sby_profiles dibuat otomatis oleh website saat anggota pertama login
-- (project Supabase dipakai bersama MGMP Jatim, jadi TIDAK ada trigger auth baru
-- agar pendaftar Jatim tidak ikut membuat profil Surabaya, begitu pula sebaliknya).

-- Anggota tidak boleh menaikkan peran/status dirinya sendiri.
create or replace function public.sby_protect_profile()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is not null and not public.sby_is_admin() then
    new.role := old.role;
    new.status := old.status;
    new.email := old.email;
  end if;
  return new;
end;
$$;

drop trigger if exists sby_protect_profile_trg on public.sby_profiles;
create trigger sby_protect_profile_trg
  before update on public.sby_profiles
  for each row execute function public.sby_protect_profile();

-- Anggota tidak boleh mengubah status kehadiran / sertifikatnya.
create or replace function public.sby_protect_registration()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is not null and not public.sby_is_admin() then
    new.status := old.status;
    new.certificate_no := old.certificate_no;
    new.certificate_issued_at := old.certificate_issued_at;
    new.event_id := old.event_id;
    new.member_id := old.member_id;
  end if;
  return new;
end;
$$;

drop trigger if exists sby_protect_registration_trg on public.sby_registrations;
create trigger sby_protect_registration_trg
  before update on public.sby_registrations
  for each row execute function public.sby_protect_registration();

-- ---------- Row Level Security ----------
alter table public.sby_settings      enable row level security;
alter table public.sby_programs      enable row level security;
alter table public.sby_events        enable row level security;
alter table public.sby_materials     enable row level security;
alter table public.sby_gallery       enable row level security;
alter table public.sby_slides        enable row level security;
alter table public.sby_videos        enable row level security;
alter table public.sby_profiles      enable row level security;
alter table public.sby_registrations enable row level security;
alter table public.sby_messages      enable row level security;

-- Konten publik: semua boleh membaca, hanya admin boleh menulis.
do $$
declare t text;
begin
  foreach t in array array['sby_settings','sby_programs','sby_events','sby_materials','sby_gallery','sby_slides','sby_videos'] loop
    execute format('drop policy if exists %I on public.%I', t || '_public_read', t);
    execute format('create policy %I on public.%I for select using (true)', t || '_public_read', t);
    execute format('drop policy if exists %I on public.%I', t || '_admin_write', t);
    execute format('create policy %I on public.%I for all using (public.sby_is_admin()) with check (public.sby_is_admin())', t || '_admin_write', t);
  end loop;
end $$;

-- Profil: hanya pemiliknya dan admin. Publik tidak bisa membaca.
drop policy if exists sby_profiles_select on public.sby_profiles;
create policy sby_profiles_select on public.sby_profiles
  for select using (id = auth.uid() or public.sby_is_admin());
drop policy if exists sby_profiles_insert on public.sby_profiles;
create policy sby_profiles_insert on public.sby_profiles
  for insert with check (id = auth.uid() and role = 'member' and status = 'pending');
drop policy if exists sby_profiles_update on public.sby_profiles;
create policy sby_profiles_update on public.sby_profiles
  for update using (id = auth.uid() or public.sby_is_admin())
  with check (id = auth.uid() or public.sby_is_admin());
drop policy if exists sby_profiles_delete on public.sby_profiles;
create policy sby_profiles_delete on public.sby_profiles
  for delete using (public.sby_is_admin());

-- Pendaftaran: anggota terverifikasi mendaftar untuk dirinya sendiri.
drop policy if exists sby_registrations_select on public.sby_registrations;
create policy sby_registrations_select on public.sby_registrations
  for select using (member_id = auth.uid() or public.sby_is_admin());
drop policy if exists sby_registrations_insert on public.sby_registrations;
create policy sby_registrations_insert on public.sby_registrations
  for insert with check (
    member_id = auth.uid()
    and public.sby_is_approved_member()
    and exists (select 1 from public.sby_events e where e.id = event_id and e.registration_open)
    and public.sby_event_has_quota(event_id)
  );
drop policy if exists sby_registrations_update on public.sby_registrations;
create policy sby_registrations_update on public.sby_registrations
  for update using (public.sby_is_admin()) with check (public.sby_is_admin());
drop policy if exists sby_registrations_delete on public.sby_registrations;
create policy sby_registrations_delete on public.sby_registrations
  for delete using (member_id = auth.uid() or public.sby_is_admin());

-- Pesan kontak: siapa pun boleh mengirim, hanya admin boleh membaca.
drop policy if exists sby_messages_insert on public.sby_messages;
create policy sby_messages_insert on public.sby_messages
  for insert with check (true);
drop policy if exists sby_messages_admin on public.sby_messages;
create policy sby_messages_admin on public.sby_messages
  for select using (public.sby_is_admin());
drop policy if exists sby_messages_admin_update on public.sby_messages;
create policy sby_messages_admin_update on public.sby_messages
  for update using (public.sby_is_admin()) with check (public.sby_is_admin());
drop policy if exists sby_messages_admin_delete on public.sby_messages;
create policy sby_messages_admin_delete on public.sby_messages
  for delete using (public.sby_is_admin());

-- ---------- Storage: bucket sby-media (foto & berkas) ----------
insert into storage.buckets (id, name, public)
values ('sby-media', 'sby-media', true)
on conflict (id) do update set public = true;

drop policy if exists sby_media_public_read on storage.objects;
create policy sby_media_public_read on storage.objects
  for select using (bucket_id = 'sby-media');
drop policy if exists sby_media_admin_insert on storage.objects;
create policy sby_media_admin_insert on storage.objects
  for insert with check (bucket_id = 'sby-media' and public.sby_is_admin());
drop policy if exists sby_media_admin_update on storage.objects;
create policy sby_media_admin_update on storage.objects
  for update using (bucket_id = 'sby-media' and public.sby_is_admin());
drop policy if exists sby_media_admin_delete on storage.objects;
create policy sby_media_admin_delete on storage.objects
  for delete using (bucket_id = 'sby-media' and public.sby_is_admin());

-- ---------- Isi awal ----------
insert into public.sby_settings (key, value) values
  ('org_name', 'MGMP Informatika SMK Surabaya'),
  ('logo_url', ''),
  ('tagline', 'Ruang bertumbuh guru Informatika SMK se-Kota Surabaya'),
  ('about', 'Musyawarah Guru Mata Pelajaran (MGMP) Informatika SMK Surabaya adalah wadah kolaborasi guru Informatika sekolah menengah kejuruan untuk mengembangkan kompetensi profesional, menyusun perangkat ajar, dan berbagi praktik baik pembelajaran yang relevan dengan dunia kerja dan perkembangan teknologi.'),
  ('visi', 'Terwujudnya guru Informatika SMK Surabaya yang profesional, inovatif, dan berdaya saing global.'),
  ('misi', E'Mengembangkan kompetensi pedagogik dan profesional guru Informatika.\nMemfasilitasi kolaborasi penyusunan perangkat ajar dan asesmen.\nMendorong inovasi pembelajaran berbasis teknologi dan kecerdasan artifisial.\nMembangun jejaring dengan dunia usaha, dunia industri, dan perguruan tinggi.'),
  ('ketua_name', 'Budi Santosa'),
  ('ketua_title', 'Ketua MGMP Informatika SMK Surabaya'),
  ('sambutan', ''),
  ('secretariat', 'Sekertariat : SMKN 12 Surabaya'),
  ('address', 'Jl. Siwalankerto Permai 1A Surabaya'),
  ('email', ''),
  ('phone', ''),
  ('whatsapp', ''),
  ('instagram', ''),
  ('youtube', ''),
  ('signer_name', 'Budi Santosa'),
  ('signer_title', 'Ketua MGMP Informatika SMK Surabaya'),
  ('cert_prefix', 'MGMP-INF-SMK-SBY')
on conflict (key) do nothing;

insert into public.sby_programs (title, description, icon, sort)
select * from (values
  ('Workshop & Bimtek', 'Pelatihan terstruktur untuk menguatkan kompetensi guru: pembelajaran Informatika, KKA, pemrograman, jaringan, dan kecerdasan artifisial.', 'wrench', 1),
  ('Kolaborasi Perangkat Ajar', 'Penyusunan bersama ATP, modul ajar, LKPD, asesmen, dan media pembelajaran yang siap pakai di kelas SMK.', 'book', 2),
  ('Berbagi Praktik Baik', 'Forum diskusi profesional antarguru untuk bertukar pengalaman, strategi mengajar, dan solusi persoalan pembelajaran.', 'users', 3),
  ('Kemitraan Industri', 'Menjembatani sekolah dengan dunia usaha dan dunia industri agar pembelajaran selaras kebutuhan kerja.', 'briefcase', 4)
) as v(title, description, icon, sort)
where not exists (select 1 from public.sby_programs);

-- Foto profil anggota MGMP Informatika SMK Surabaya
-- Jalankan SEKALI di Supabase Dashboard > SQL Editor > New query > Run.
-- Aman dijalankan ulang.

-- 1. Kolom URL foto pada profil anggota
alter table public.sby_profiles
  add column if not exists photo_url text not null default '';

-- 2. Anggota boleh upload/ganti/hapus foto di foldernya sendiri:
--    sby-media/avatar/<user-id>/...
--    (sebelumnya bucket sby-media hanya boleh ditulis admin)
drop policy if exists sby_media_member_avatar_insert on storage.objects;
create policy sby_media_member_avatar_insert on storage.objects
  for insert with check (
    bucket_id = 'sby-media'
    and (storage.foldername(name))[1] = 'avatar'
    and (storage.foldername(name))[2] = auth.uid()::text
  );

drop policy if exists sby_media_member_avatar_update on storage.objects;
create policy sby_media_member_avatar_update on storage.objects
  for update using (
    bucket_id = 'sby-media'
    and (storage.foldername(name))[1] = 'avatar'
    and (storage.foldername(name))[2] = auth.uid()::text
  );

drop policy if exists sby_media_member_avatar_delete on storage.objects;
create policy sby_media_member_avatar_delete on storage.objects
  for delete using (
    bucket_id = 'sby-media'
    and (storage.foldername(name))[1] = 'avatar'
    and (storage.foldername(name))[2] = auth.uid()::text
  );
-- Membaca foto tetap publik lewat policy sby_media_public_read yang sudah ada.

-- Verifikasi QR kartu anggota MGMP Informatika SMK Surabaya
-- Jalankan SEKALI di Supabase > SQL Editor > New query > Run.
-- Aman: publik hanya bisa mencocokkan SATU nomor kartu.
-- Yang tampil hanya nama, sekolah, kabupaten/kota, foto, status.
-- Email, nomor WA, dan NIP tidak pernah dikeluarkan.
-- Daftar anggota tidak bisa diambil sekaligus (beda dengan Synova).

create or replace function public.sby_verifikasi_anggota(nomor text)
returns table (name text, school text, city text, photo_url text, status text)
language sql
security definer
set search_path = public
stable
as $$
  select p.name, p.school, p.city, p.photo_url, p.status
  from public.sby_profiles p
  where p.status = 'approved'
    and upper(trim(nomor)) =
        'MGMP-INF-SBY-'
        || extract(year from (p.created_at at time zone 'Asia/Jakarta'))::int::text
        || '-'
        || upper(right(regexp_replace(p.id::text, '[^a-zA-Z0-9]', '', 'g'), 6))
  limit 1;
$$;

revoke all on function public.sby_verifikasi_anggota(text) from public;
grant execute on function public.sby_verifikasi_anggota(text) to anon, authenticated;

-- Dashboard Anggota MGMP Informatika SMK Surabaya
-- Jalankan SEKALI di Supabase > SQL Editor > New query > Run.
-- Aman: publik hanya melihat nama, sekolah, kabupaten/kota anggota approved.
-- Email, nomor WA, dan NIP tidak pernah dikeluarkan.

create or replace function public.sby_dashboard_anggota()
returns table (name text, school text, city text)
language sql
security definer
set search_path = public
stable
as $$
  select p.name, p.school, p.city
  from public.sby_profiles p
  where p.status = 'approved'
  order by coalesce(nullif(trim(p.city), ''), 'Belum diisi'), p.name;
$$;

revoke all on function public.sby_dashboard_anggota() from public;
grant execute on function public.sby_dashboard_anggota() to anon, authenticated;

-- =====================================================================
-- Admin awal: akun ketua yang sudah terdaftar di project Supabase ini
-- langsung dijadikan admin + approved di tabel Surabaya.
-- (Kalau akun belum ada, daftar dulu di Portal Anggota website ini,
-- lalu jalankan ulang file ini.)
insert into public.sby_profiles (id, email, name, city, role, status)
select id, email, 'Budi Santosa', 'Surabaya', 'admin', 'approved'
from auth.users
where lower(email) = 'budisantosa80@guru.smk.belajar.id'
on conflict (id) do update set role = 'admin', status = 'approved';
-- =====================================================================
