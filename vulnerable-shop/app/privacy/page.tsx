// VULN-13: privacy notice is English only (PDPA s.7(3) expects Bahasa Melayu
// and English), and it never states the purposes of processing, the visitor's
// right to access or correct their data, whether giving the data is optional,
// or who to contact.
export default function PrivacyPage() {
  return (
    <>
      <h1>Privacy</h1>
      <p>
        We collect information you give us when you shop with KedaiMaju. We may use this information
        for business purposes and may share it with our partners and service providers, including
        partners outside Malaysia.
      </p>
      <p>By using this website you agree to this policy.</p>
    </>
  );
}
