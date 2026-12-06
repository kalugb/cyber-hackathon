import { Pool } from "pg";

// planted: connection URL hard-coded in the repo
export const pool = new Pool({ connectionString: "postgres://shopadmin:Sup3rS3cret2024@db:5432/shop" });
