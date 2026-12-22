// Text from a receipt, a log, or a request is somebody else's. A report prints it, and a reader trusts the lines of the
// report, so each line goes through this before it is printed.
/** Shows each control character, a line break and a bidirectional control too, as an escape, so that a value cannot start a line of its own or change the order of the text around it. */
export const oneLine = (s: string): string => s.replace(/[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
