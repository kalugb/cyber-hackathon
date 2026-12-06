/** Shape of the JSON printed by scripts/pilot-facts.php. */
export type FileInfo = { name: string; bytes: number | null; mode: string | null; uid: number | null; mtime: string | null; sha256: string | null };

export type Facts = {
  collected_at: string;
  wordpress: string;
  hpos: boolean;
  plugins: Record<string, { version: string; active: boolean }>;
  users: { login: string; roles: string[]; caps: Record<string, boolean> }[];
  roles: Record<string, string[]>;
  synthetic_order_ids: number[];
  export: { menu_rule: string; filter_hook: string; plugin_tmp: FileInfo[]; scheduled_jobs: number };
  updraft: null | {
    capability: string;
    can_manage_filter: string;
    dir: string;
    dir_under_webroot: boolean;
    htaccess: string | null;
    files: FileInfo[];
    latest_db_backup: null | { timestamp: number; db_files: string[] };
    encryption_phrase_set: boolean;
    remote_storage: string[];
  };
  mariadb: { variables: Record<string, string>; encryption_plugins: string[]; encrypted_tablespaces: number | null };
};

export const userFacts = (facts: Facts, login: string) => facts.users.find((u) => u.login === login);
