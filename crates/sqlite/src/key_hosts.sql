-- SPDX-License-Identifier: AGPL-3.0-only
-- NULL inherits the distribution host. An empty host and empty path mark
-- a retained signer certificate, outside every public namespace.
ALTER TABLE release_files ADD COLUMN key_host TEXT;
-- Recover single-certificate APT releases only. Never infer a signer from
-- a two-certificate transition or from the current set of public URLs.
INSERT OR IGNORE INTO release_files(release,path,sha256,size,shared_key,key_host)
 SELECT d.id,'',f.sha256,f.size,0,''
 FROM releases d JOIN release_files f ON f.release=d.id
 WHERE json_extract(d.config,'$.format')='deb'
 AND coalesce(json_extract(d.config,'$.key_routes.extra_key'),'')=''
 AND (f.shared_key=1 OR (json_extract(d.config,'$.repo_key')=1 AND
      f.path=CASE WHEN d.prefix='' THEN '' ELSE d.prefix||'/' END ||
      coalesce(nullif(json_extract(d.config,'$.key_routes.repo_name'),''),'key.asc')));
