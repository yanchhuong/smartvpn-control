/** Sample counts of refused requests for the last 7 days, today last. The reasons are the API's own refusals. */
export const REFUSED: [string, number[]][] = [
  ["Unusable code", [1, 0, 0, 2, 3, 0, 0]], ["Revoked device", [0, 1, 0, 4, 1, 0, 1]], ["Expired request", [2, 3, 1, 0, 2, 1, 0]], ["Replayed request", [0, 0, 0, 1, 0, 0, 0]], ["Console sign-in", [1, 0, 2, 5, 0, 1, 1]],
];
