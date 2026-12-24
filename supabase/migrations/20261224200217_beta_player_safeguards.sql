-- KitHunter beta player safeguards. Administrator membership is provisioned separately by the project owner.
create table kithunter_private.safety_admins (
  user_id uuid primary key references auth.users(id) on delete cascade
);
create table kithunter_private.player_blocks (
  blocker_id uuid not null references auth.users(id) on delete cascade,
  blocked_id uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (blocker_id,blocked_id), check (blocker_id<>blocked_id)
);
create index on kithunter_private.player_blocks(blocked_id,blocker_id);
create table kithunter_private.photo_reports (
  id uuid primary key default gen_random_uuid(),
  photo_id uuid not null references public.gallery_photos(id) on delete cascade,
  reporter_id uuid references auth.users(id) on delete set null,
  reason text not null check(reason in ('harassment','privacy','sexual','violence','spam','other','urgent')),
  details text not null default '' check (length(details)<=500),
  created_at timestamptz not null default now(),
  reviewed_at timestamptz,
  reviewed_by uuid references auth.users(id) on delete set null,
  decision text check (decision in ('dismiss','remove')),
  unique(photo_id,reporter_id)
);
create index on kithunter_private.photo_reports(reporter_id,created_at);
create index on kithunter_private.photo_reports(created_at) where reviewed_at is null;
create table kithunter_private.deleting_accounts (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);
alter table kithunter_private.safety_admins enable row level security;
alter table kithunter_private.player_blocks enable row level security;
alter table kithunter_private.photo_reports enable row level security;
alter table kithunter_private.deleting_accounts enable row level security;
revoke all on kithunter_private.safety_admins,kithunter_private.player_blocks,kithunter_private.photo_reports,kithunter_private.deleting_accounts from public,anon,authenticated;
alter table public.gallery_photos add column moderation_state text not null default 'visible' check(moderation_state in ('visible','urgent_hidden','removed'));
-- The client has no permission to set moderation_state.
revoke update on public.gallery_photos from anon,authenticated;
create function kithunter_private.safety_active() returns boolean language sql stable security definer set search_path='' as $$
 select exists(select 1 from auth.users u where u.id=auth.uid() and u.email_confirmed_at is not null)
 and not exists(select 1 from kithunter_private.deleting_accounts d where d.user_id=auth.uid())
$$;
create function kithunter_private.safety_admin() returns boolean language sql stable security definer set search_path='' as $$
 select kithunter_private.safety_active() and exists(select 1 from kithunter_private.safety_admins a where a.user_id=auth.uid())
$$;
create function kithunter_private.safety_blocked(other_id uuid) returns boolean language sql stable security definer set search_path='' as $$
 select auth.uid() is null or exists(select 1 from kithunter_private.player_blocks b where (b.blocker_id=auth.uid() and b.blocked_id=other_id) or (b.blocked_id=auth.uid() and b.blocker_id=other_id))
$$;
create function kithunter_private.safety_photo_visible(photo uuid) returns boolean language sql stable security definer set search_path='' as $$
 select kithunter_private.safety_active() and exists(select 1 from public.gallery_photos p where p.id=photo and p.moderation_state='visible' and not kithunter_private.safety_blocked(p.user_id))
$$;
create function kithunter_private.safety_review_object(path text) returns boolean language sql stable security definer set search_path='' as $$
 select kithunter_private.safety_admin() and exists(select 1 from public.gallery_photos p join kithunter_private.photo_reports r on r.photo_id=p.id where p.object_path=path and r.reviewed_at is null)
$$;
create policy safety_gallery_read on public.gallery_photos as restrictive for select to authenticated
 using (kithunter_private.safety_active() and moderation_state='visible' and not kithunter_private.safety_blocked(user_id));
create policy safety_likes_read on public.gallery_likes as restrictive for select to authenticated
 using (kithunter_private.safety_photo_visible(photo_id) and not kithunter_private.safety_blocked(user_id));
create policy safety_likes_write on public.gallery_likes as restrictive for insert to authenticated
 with check (kithunter_private.safety_photo_visible(photo_id));
create function kithunter_private.safety_winner_visible(photo uuid) returns boolean language sql stable security definer set search_path='' as $$
 select not exists(select 1 from public.gallery_photos where id=photo and moderation_state<>'visible')
$$;
revoke all on function kithunter_private.safety_winner_visible(uuid) from public,anon,authenticated;
grant execute on function kithunter_private.safety_winner_visible(uuid) to authenticated;
create policy safety_winners_read on public.photo_week_winners as restrictive for select to authenticated
 using (kithunter_private.safety_active() and not kithunter_private.safety_blocked(user_id) and kithunter_private.safety_winner_visible(photo_id));
create policy safety_storage_upload on storage.objects as restrictive for insert to authenticated
 with check(bucket_id<>'hunter-gallery' or kithunter_private.safety_active());
create policy safety_storage_read on storage.objects as restrictive for select to authenticated
 using(bucket_id<>'hunter-gallery' or kithunter_private.safety_active());
create policy safety_storage_review on storage.objects for select to authenticated
 using(bucket_id='hunter-gallery' and kithunter_private.safety_review_object(name));
create function kithunter_private.safety_report(p_photo uuid,p_reason text,p_details text) returns void language plpgsql security definer set search_path='' as $$
 declare u uuid:=auth.uid(); owner uuid; state text;
 begin
 if not kithunter_private.safety_active() then raise exception 'Verified login required'; end if;
 if p_reason is null or p_reason not in ('harassment','privacy','sexual','violence','spam','other','urgent') or length(coalesce(p_details,''))>500 then raise exception 'Invalid report'; end if;
 perform pg_advisory_xact_lock(hashtextextended(u::text,4287));
 select user_id,moderation_state into owner,state from public.gallery_photos where id=p_photo for update;
 if not found or owner=u or kithunter_private.safety_blocked(owner) then raise exception 'Photo unavailable'; end if;
 if exists(select 1 from kithunter_private.photo_reports where photo_id=p_photo and reporter_id=u) then return; end if;
 if state<>'visible' then raise exception 'Photo unavailable'; end if;
 if (select count(*) from kithunter_private.photo_reports where reporter_id=u and created_at>now()-interval '24 hours')>=20 then raise exception 'Daily report limit reached. Contact support for urgent issues.'; end if;
 if p_reason='urgent' and (select count(*) from kithunter_private.photo_reports where reporter_id=u and reason='urgent' and created_at>now()-interval '24 hours')>=3 then raise exception 'Urgent report limit reached. Contact support.'; end if;
 insert into kithunter_private.photo_reports(photo_id,reporter_id,reason,details) values(p_photo,u,p_reason,coalesce(p_details,''));
 if p_reason='urgent' then update public.gallery_photos set moderation_state='urgent_hidden' where id=p_photo; end if;
 end $$;
create function kithunter_private.safety_block(p_user uuid) returns void language plpgsql security definer set search_path='' as $$
 begin
 if not kithunter_private.safety_active() or p_user is null or p_user=auth.uid() or not exists(select 1 from public.hunter_profiles where id=p_user) then raise exception 'User unavailable'; end if;
 insert into kithunter_private.player_blocks(blocker_id,blocked_id) values(auth.uid(),p_user) on conflict do nothing;
 end $$;
create function kithunter_private.safety_unblock(p_user uuid) returns void language sql security definer set search_path='' as $$
 delete from kithunter_private.player_blocks where blocker_id=auth.uid() and blocked_id=p_user and kithunter_private.safety_active()
$$;
create function kithunter_private.safety_blocks() returns table(user_id uuid,username text) language sql stable security definer set search_path='' as $$
 select b.blocked_id,h.username from kithunter_private.player_blocks b join public.hunter_profiles h on h.id=b.blocked_id where b.blocker_id=auth.uid() and kithunter_private.safety_active() order by h.username
$$;
create function kithunter_private.safety_reports() returns table(report_id uuid,photo_id uuid,hunter_name text,object_path text,caption text,moderation_state text,reason text,details text,created_at timestamptz) language plpgsql security definer set search_path='' as $$
 begin
 if not kithunter_private.safety_admin() then raise exception 'Administrator access required'; end if;
 return query select r.id,p.id,p.hunter_name,p.object_path,p.caption,p.moderation_state,r.reason,r.details,r.created_at from kithunter_private.photo_reports r join public.gallery_photos p on p.id=r.photo_id where r.reviewed_at is null order by (r.reason='urgent') desc,r.created_at limit 100;
 end $$;
create function kithunter_private.safety_review(p_photo uuid,p_action text) returns void language plpgsql security definer set search_path='' as $$
 begin
 if not kithunter_private.safety_admin() then raise exception 'Administrator access required'; end if;
 if p_action is null or p_action not in ('dismiss','remove') then raise exception 'Invalid action'; end if;
 perform 1 from public.gallery_photos where id=p_photo for update;
 if not found or not exists(select 1 from kithunter_private.photo_reports where photo_id=p_photo and reviewed_at is null) then raise exception 'No pending report'; end if;
 update public.gallery_photos set moderation_state=case when p_action='remove' then 'removed' else 'visible' end where id=p_photo;
 update kithunter_private.photo_reports set reviewed_at=now(),reviewed_by=auth.uid(),decision=p_action where photo_id=p_photo and reviewed_at is null;
 end $$;
create or replace function kithunter_private.photo_likers(p_photo uuid) returns table(username text) language sql security definer set search_path='' as $$
 select h.username from public.gallery_likes l join public.hunter_profiles h on h.id=l.user_id join public.gallery_photos p on p.id=l.photo_id where p.id=p_photo and p.user_id=auth.uid() and kithunter_private.safety_active() and p.moderation_state='visible' and not kithunter_private.safety_blocked(l.user_id) order by h.username
$$;
create or replace function kithunter_private.close_photo_week() returns void language plpgsql security definer set search_path='' as $$
 declare w date:=date_trunc('week',clock_timestamp() at time zone 'UTC')::date-7;
 begin
 perform pg_advisory_xact_lock(728194);
 insert into kithunter_private.photo_week_closed values(w) on conflict do nothing;
 if not found then return; end if;
 insert into public.photo_week_winners select w,p.id,p.user_id,p.hunter_name,count(l.user_id),p.caption from public.gallery_photos p join public.gallery_likes l on l.photo_id=p.id where p.moderation_state='visible' and not exists(select 1 from kithunter_private.player_blocks b where (b.blocker_id=p.user_id and b.blocked_id=l.user_id) or (b.blocked_id=p.user_id and b.blocker_id=l.user_id)) and p.created_at >= (w::timestamp at time zone 'UTC') and p.created_at < ((w+7)::timestamp at time zone 'UTC') group by p.id order by count(l.user_id) desc,p.created_at,p.id limit 1 on conflict do nothing;
 end $$;
-- Anonymize outstanding reports if their reporter deletes their account, so urgent content stays in the review queue.
create function kithunter_private.safety_scrub_reporter() returns trigger language plpgsql security definer set search_path='' as $$
 begin
 update kithunter_private.photo_reports set details='' where reporter_id=old.id;
 return old;
 end $$;
revoke all on function kithunter_private.safety_scrub_reporter() from public,anon,authenticated;
create trigger safety_scrub_reporter before delete on auth.users for each row execute function kithunter_private.safety_scrub_reporter();
-- Once confirmed, prevent new gallery uploads/posts while the deletion service removes files.
create function kithunter_private.safety_guard_new_photo() returns trigger language plpgsql security definer set search_path='' as $$
 begin
 if exists(select 1 from kithunter_private.deleting_accounts where user_id=new.user_id) then raise exception 'Account deletion in progress'; end if;
 return new;
 end $$;
create trigger safety_guard_new_photo before insert on public.gallery_photos for each row execute function kithunter_private.safety_guard_new_photo();
-- Delete public winner snapshots with the authentication account.
alter table public.photo_week_winners add constraint safety_winner_user_fk foreign key(user_id) references auth.users(id) on delete cascade not valid;
create function public.safety_is_admin() returns boolean language sql set search_path='' as $$ select kithunter_private.safety_admin() $$;
revoke all on function public.safety_is_admin() from public,anon,authenticated;
grant execute on function public.safety_is_admin() to authenticated;
create function public.safety_report(p_photo uuid,p_reason text,p_details text) returns void language sql set search_path='' as $$ select kithunter_private.safety_report(p_photo,p_reason,p_details) $$;
revoke all on function public.safety_report(uuid,text,text) from public,anon,authenticated;
grant execute on function public.safety_report(uuid,text,text) to authenticated;
create function public.safety_block(p_user uuid) returns void language sql set search_path='' as $$ select kithunter_private.safety_block(p_user) $$;
revoke all on function public.safety_block(uuid) from public,anon,authenticated;
grant execute on function public.safety_block(uuid) to authenticated;
create function public.safety_unblock(p_user uuid) returns void language sql set search_path='' as $$ select kithunter_private.safety_unblock(p_user) $$;
revoke all on function public.safety_unblock(uuid) from public,anon,authenticated;
grant execute on function public.safety_unblock(uuid) to authenticated;
create function public.safety_blocks() returns table(user_id uuid,username text) language sql set search_path='' as $$ select * from kithunter_private.safety_blocks() $$;
revoke all on function public.safety_blocks() from public,anon,authenticated;
grant execute on function public.safety_blocks() to authenticated;
create function public.safety_reports() returns table(report_id uuid,photo_id uuid,hunter_name text,object_path text,caption text,moderation_state text,reason text,details text,created_at timestamptz) language sql set search_path='' as $$ select * from kithunter_private.safety_reports() $$;
revoke all on function public.safety_reports() from public,anon,authenticated;
grant execute on function public.safety_reports() to authenticated;
create function public.safety_review(p_photo uuid,p_action text) returns void language sql set search_path='' as $$ select kithunter_private.safety_review(p_photo,p_action) $$;
revoke all on function public.safety_review(uuid,text) from public,anon,authenticated;
grant execute on function public.safety_review(uuid,text) to authenticated;
revoke all on function kithunter_private.safety_active() from public,anon,authenticated;
grant execute on function kithunter_private.safety_active() to authenticated;
revoke all on function kithunter_private.safety_admin() from public,anon,authenticated;
grant execute on function kithunter_private.safety_admin() to authenticated;
revoke all on function kithunter_private.safety_blocked(uuid) from public,anon,authenticated;
grant execute on function kithunter_private.safety_blocked(uuid) to authenticated;
revoke all on function kithunter_private.safety_photo_visible(uuid) from public,anon,authenticated;
grant execute on function kithunter_private.safety_photo_visible(uuid) to authenticated;
revoke all on function kithunter_private.safety_review_object(text) from public,anon,authenticated;
grant execute on function kithunter_private.safety_review_object(text) to authenticated;
revoke all on function kithunter_private.safety_report(uuid,text,text) from public,anon,authenticated;
grant execute on function kithunter_private.safety_report(uuid,text,text) to authenticated;
revoke all on function kithunter_private.safety_block(uuid) from public,anon,authenticated;
grant execute on function kithunter_private.safety_block(uuid) to authenticated;
revoke all on function kithunter_private.safety_unblock(uuid) from public,anon,authenticated;
grant execute on function kithunter_private.safety_unblock(uuid) to authenticated;
revoke all on function kithunter_private.safety_blocks() from public,anon,authenticated;
grant execute on function kithunter_private.safety_blocks() to authenticated;
revoke all on function kithunter_private.safety_reports() from public,anon,authenticated;
grant execute on function kithunter_private.safety_reports() to authenticated;
revoke all on function kithunter_private.safety_review(uuid,text) from public,anon,authenticated;
grant execute on function kithunter_private.safety_review(uuid,text) to authenticated;
revoke all on function kithunter_private.safety_guard_new_photo() from public,anon,authenticated;
-- Service-only deletion RPCs. The Edge Function has already checked the caller's password and account ID.
create function public.safety_begin_deletion(p_user uuid) returns void language plpgsql security invoker set search_path='' as $$
 begin
 if current_user <> 'service_role' then raise exception 'Service only'; end if;
 insert into kithunter_private.deleting_accounts(user_id) values(p_user) on conflict do nothing;
 end $$;
create function public.safety_deletion_paths(p_user uuid) returns table(object_path text) language sql security invoker set search_path='' as $$
 select name from storage.objects where bucket_id='hunter-gallery' and (owner_id=p_user::text or (storage.foldername(name))[1]=p_user::text) order by name limit 100
$$;
grant usage on schema kithunter_private to service_role;
grant select,insert on kithunter_private.deleting_accounts to service_role;
create policy safety_delete_service on kithunter_private.deleting_accounts to service_role using (true) with check (true);
revoke all on function public.safety_begin_deletion(uuid),public.safety_deletion_paths(uuid) from public,anon,authenticated;
grant execute on function public.safety_begin_deletion(uuid),public.safety_deletion_paths(uuid) to service_role;
