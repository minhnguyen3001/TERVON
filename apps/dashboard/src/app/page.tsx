import Link from "next/link";

export default function OverviewPage() {
  return (
    <>
      <h1 className="text-2xl font-semibold">Overview</h1>
      <p className="mt-2 text-muted">
        A summary of your analyses will appear here once you have submitted some. Start from{" "}
        <Link href="/analyze" className="rounded text-accent underline">
          Analyze
        </Link>{" "}
        or try one of the{" "}
        <Link href="/samples" className="rounded text-accent underline">
          Samples
        </Link>
        .
      </p>
    </>
  );
}
