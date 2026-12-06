export default async function LoginPage({
  searchParams,
}: {
  searchParams: Promise<{ error?: string }>;
}) {
  const { error } = await searchParams;
  return (
    <>
      <h1>Log in</h1>
      {error && <p className="error">Wrong email or password.</p>}
      <form className="form" method="post" action="/api/auth/login">
        <label>
          Email
          <input name="email" type="email" required />
        </label>
        <label>
          Password
          <input name="password" type="password" required />
        </label>
        <button type="submit">Log in</button>
      </form>
      <p className="muted">Demo account: demo@example.com / demo1234</p>
    </>
  );
}
