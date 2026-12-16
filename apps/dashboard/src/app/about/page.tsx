import { ENGINES_COMING, ENGINES_TODAY } from "@/lib/engines";

export const metadata = { title: "About and limits | TERVON" };

export default function AboutPage() {
  return (
    <div className="max-w-3xl space-y-6">
      <h1 className="text-2xl font-semibold">About and limits</h1>
      <p className="text-muted">
        TERVON is an AI cybersecurity intelligence platform that is being built in stages. This page says what works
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
        </ul>
        <p className="mt-3 rounded border border-l-8 border-warn bg-surface p-3 font-medium">
          Do not upload private material.
        </p>
      </section>

      <section aria-labelledby="data-heading">
        <h2 id="data-heading" className="text-lg font-semibold">
          Data
        </h2>
        {/* Privacy wording: needs owner approval before it goes live. */}
        <ul className="mt-2 list-disc space-y-1 pl-5">
          <li>What you submit is deleted as soon as its analysis finishes.</li>
          <li>
            Results from a demo session are deleted when the session ends, one hour after it starts, together with
            everything else the session created.
          </li>
          <li>
            To limit abuse, TERVON keeps a keyed hash of your IP address, never the address itself. The hash changes every
            day and the counters that use it are deleted after two hours.
          </li>
        </ul>
      </section>
    </div>
  );
}
