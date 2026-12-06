// shortcut: manual copy of backend/rules/org.yaml (the source of truth), update by hand when it changes; replace with an API call once the backend exposes one.
export const orgRules = [
  {
    id: "ORG-CONTACT-001",
    title: "No visible data-protection contact",
    ref: "Org policy: customers must be able to reach a DPO or privacy contact",
    severity: "medium",
    description: "Customers have no clear email or contact for privacy questions or data access requests.",
    fix_hint: "Show a privacy contact email (for example privacy@yourshop.my) in the footer and privacy notice.",
  },
];
