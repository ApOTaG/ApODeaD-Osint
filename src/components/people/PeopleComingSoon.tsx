// @part Q1 fixes | author: fixer-01
import { UserCheck } from "lucide-react";

/**
 * @fix U-6 | author: fixer-01
 * Placeholder only: no inputs, no API route, no provider calls. The planned feature is a privacy self-check in which a person
 * verifies ONLY their own identifiers, after ownership of each identifier has been confirmed.
 */
export function PeopleComingSoon() {
  return (
    <section aria-labelledby="people-title" className="rise flex flex-col gap-5 rounded-lg border border-border-strong bg-surface p-6 sm:p-8">
      <div className="flex items-center gap-3 text-primary-hover">
        <UserCheck aria-hidden="true" className="size-6" />
        <p className="font-mono text-xs font-semibold uppercase tracking-widest">Coming soon</p>
      </div>
      <h1 id="people-title" className="text-2xl font-bold tracking-tight">
        Coming soon: self-check
      </h1>
      <p className="text-muted">
        A privacy self-check is planned for people who want to see what is publicly exposed about <strong className="text-fg">themselves</strong>.
        It will only ever look at identifiers you own, and only after you have confirmed that ownership. It will never be a way to
        look people up.
      </p>
      <ul className="flex list-disc flex-col gap-1.5 pl-5 text-sm text-muted">
        <li>Ownership confirmation first, for every identifier you want checked.</li>
        <li>No searching for other people, no name or e-mail lookups on someone else&apos;s behalf.</li>
        <li>Nothing here runs yet: this page has no inputs and makes no requests to any data source.</li>
      </ul>
      <p className="text-sm text-faint">
        Until then, ApODeaD Osint maps organizations and network infrastructure only, never individuals.
      </p>
    </section>
  );
}
