// What `cap login` prints when the second step is approved in a browser (audit T-29).
// The approve page shows three numbers; the owner picks the one printed here, so a
// sign-in they did not start (or were talked into approving) cannot be approved by mistake.

export function approveMessage(approveUrl: string, match: number | null): string {
  const pick = match === null
    ? ""
    : `
On that page, pick this number:  ${match}
(If the page asks for a number you did not see here, you did not start that sign-in: close it.)
`;
  return `This account asks for a second step. Open this link, check the device and place, and approve there:

  ${approveUrl}
${pick}
Waiting (5 minutes)…
`;
}
