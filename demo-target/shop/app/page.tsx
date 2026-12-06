// planted: no privacy notice, and the form collects an IC number over plain HTTP.
export default async function Home({ searchParams }: { searchParams: Promise<{ q?: string }> }) {
  const { q } = await searchParams;
  return (
    <main>
      <h1>Kedai Demo</h1>
      {/* planted: reflected XSS */}
      <p dangerouslySetInnerHTML={{ __html: q ? `Search results for ${q}` : "Welcome" }} />
      <form action="/api/register" method="post">
        <input name="email" type="email" />
        <input name="password" type="password" />
        <input name="ic_number" />
        <input name="address" />
        <button>Register</button>
      </form>
    </main>
  );
}
