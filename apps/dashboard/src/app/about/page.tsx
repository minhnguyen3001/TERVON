import { ENGINES_COMING, ENGINES_TODAY } from "@/lib/engines";

export const metadata = { title: "About and limits | TERVON" };

export default function AboutPage() {
  return (
    <div className="max-w-3xl space-y-6">
      <h1 className="text-2xl font-semibold">About and limits</h1>
      <p className="text-muted">
        TERVON is a cybersecurity analysis platform that is being built in stages. This page says what works
        today and what does not.
      </p>

      <section aria-labelledby="today-heading">
        <h2 id="today-heading" className="text-lg font-semibold">
          What exists today
        </h2>
        <ul aria-label="What exists today" className="mt-2 list-disc space-y-1 pl-5">
          {ENGINES_TODAY.map((e) => (
            <li key={e.name}>{e.text}</li>
          ))}
        </ul>
        <p className="mt-2 text-sm text-muted">
          The phishing engine applies fixed rules. It does not use a model, so its findings carry no confidence number.
          The codebase engine also applies fixed rules only, and its findings carry no confidence number either.
        </p>
      </section>

      <section aria-labelledby="coming-heading">
        <h2 id="coming-heading" className="text-lg font-semibold">
          What is coming
        </h2>
        <ul aria-label="What is coming" className="mt-2 list-disc space-y-1 pl-5">
          {ENGINES_COMING.map((c) => (
            <li key={c}>{c}</li>
          ))}
        </ul>
        <p className="mt-2 text-sm text-muted">None of these exist yet.</p>
      </section>

      <section aria-labelledby="limits-heading">
        <h2 id="limits-heading" className="text-lg font-semibold">
          Limits
        </h2>
        <ul className="mt-2 list-disc space-y-1 pl-5">
          <li>
            A clean result is not a guarantee; attackers can probe this site and learn how its rules behave.
            &quot;No rule matched&quot; only means none of TERVON&apos;s rules fired.
          </li>
          <li>TERVON does not open links, check live pages, look up reputation or read attachments.</li>
          <li>
            For code, TERVON reads the files of the repository but never runs them. It does not check the listed packages
            for known problems, does not follow values across functions or files, and skips (and counts) files past its
            size, time or file-count limits.
          </li>
        </ul>
        <p className="mt-3 rounded border border-l-8 border-warn bg-surface p-3 font-medium">
          Do not upload private material.
        </p>
      </section>

      <section aria-labelledby="data-heading">
        <h2 id="data-heading" className="text-lg font-semibold">
          Data
        </h2>
        {/* Privacy wording: still needs the owner's approval before any public deployment. */}
        <ul aria-label="Data" className="mt-2 list-disc space-y-1 pl-5">
          <li>The file or text you submit is deleted from the database as soon as its analysis ends.</li>
          <li>The results can quote parts of it: links, addresses, short excerpts and the file name.</li>
          <li>Demo results are deleted when the demo session ends, one hour after it starts.</li>
          <li>Results of registered accounts are not deleted automatically.</li>
          <li>Copies may remain briefly in database storage until Postgres vacuums.</li>
          <li>
            To limit abuse, TERVON&apos;s database keeps a keyed hash of your IP address, never the address itself. The hash
            changes every day and its counters are deleted after two hours. The servers or proxies that host TERVON may
            keep their own access logs.
          </li>
        </ul>
      </section>
    </div>
  );
}
