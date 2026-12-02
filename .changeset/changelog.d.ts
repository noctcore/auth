export declare function getReleaseLine(changeset: {
  readonly id: string;
  readonly summary: string;
}): Promise<string>;
export declare function getDependencyReleaseLine(): Promise<string>;
