export default async function RegisterPage({
  searchParams,
}: {
  searchParams: Promise<{ error?: string }>;
}) {
  const { error } = await searchParams;
  return (
    <>
      <h1>Create an account</h1>
      {error && <p className="error">Could not register: that email may already be in use.</p>}
      {/* VULN-14: the sign-up form demands an IC number, which a shop does not
          need to sell kuih. PDPA s.6(3)(c): data must not be excessive. */}
      <form className="form" method="post" action="/api/auth/register">
        <label>
          Full name
          <input name="full_name" required />
        </label>
        <label>
          Email
          <input name="email" type="email" required />
        </label>
        <label>
          Password
          <input name="password" type="password" required />
        </label>
        <label>
          IC number (MyKad)
          <input name="ic_number" placeholder="900101-00-1234" required />
        </label>
        <label>
          Phone
          <input name="phone" required />
        </label>
        <label>
          Address
          <textarea name="address" rows={3} required />
        </label>
        <button type="submit">Register</button>
      </form>
    </>
  );
}
