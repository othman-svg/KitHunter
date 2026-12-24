-- KitHunter legal versions 2026-12-24-v1. No legacy accounts are auto-accepted.
begin;
create table public.hunter_legal_acceptances (
  user_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  terms_version text not null,
  privacy_version text not null,
  accepted_at timestamptz not null default now(),
  primary key (user_id, terms_version, privacy_version)
);
alter table public.hunter_legal_acceptances enable row level security;
revoke all on public.hunter_legal_acceptances from public, anon, authenticated;
grant select on public.hunter_legal_acceptances to authenticated;
grant insert (terms_version,privacy_version) on public.hunter_legal_acceptances to authenticated;
create policy own_legal_acceptance_read on public.hunter_legal_acceptances
  for select to authenticated using ((select auth.uid())=user_id);
create policy own_current_legal_acceptance_create on public.hunter_legal_acceptances
  for insert to authenticated with check ((select auth.uid())=user_id and terms_version='2026-12-24-v1' and privacy_version='2026-12-24-v1');
-- Protect both the private photo upload bucket and the publication RPC/database.
create policy legal_gallery_upload on storage.objects as restrictive
  for insert to authenticated with check (
    bucket_id <> 'hunter-gallery' or exists (
      select 1 from public.hunter_legal_acceptances a
      where a.user_id=(select auth.uid()) and a.terms_version='2026-12-24-v1' and a.privacy_version='2026-12-24-v1'
    )
  );
create function kithunter_private.require_current_photo_terms() returns trigger
language plpgsql security invoker set search_path='' as $$
begin
  if (select auth.uid()) is distinct from new.user_id or not exists(
    select 1 from public.hunter_legal_acceptances a
    where a.user_id=new.user_id and a.terms_version='2026-12-24-v1' and a.privacy_version='2026-12-24-v1'
  ) then raise exception 'Please accept the current KitHunter Terms and acknowledge the Privacy Policy before uploading. Sign in on playkithunter.com or update your app.' using errcode='42501'; end if;
  return new;
end;
$$;
revoke all on function kithunter_private.require_current_photo_terms() from public, anon, authenticated;
create trigger require_current_photo_terms before insert on public.gallery_photos
for each row execute function kithunter_private.require_current_photo_terms();
commit;
