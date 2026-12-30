export class TFile {
  constructor(
    public path = "",
    public stat: { size: number; mtime: number; ctime?: number } = { size: 0, mtime: 0 }
  ) {}
}

export async function requestUrl(_opts: unknown): Promise<never> {
  throw new Error("requestUrl should not be called directly in unit tests; inject a mock HttpTransport");
}
