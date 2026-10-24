export interface ChecklistSourceFile {
  readonly name: string;
  readonly text: string;
}

export function readChecklistDir(dir: string): readonly ChecklistSourceFile[];
