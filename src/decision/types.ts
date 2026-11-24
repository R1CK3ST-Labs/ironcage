export type DecisionQuestionType = "noul" | "choice" | "score";

export interface NoulQuestion {
  readonly type: "noul";
  readonly instructions: string;
}

export interface ChoiceQuestion {
  readonly type: "choice";
  readonly instructions: string;
  readonly criteria: Readonly<Record<string, string>>;
}

export interface ScoreQuestion {
  readonly type: "score";
  readonly instructions: string;
  readonly criteria: readonly string[];
}

export type DecisionQuestion = NoulQuestion | ChoiceQuestion | ScoreQuestion;
export type DecisionMediaKind = "image" | "audio" | "video" | "document";

export interface DecisionTextPart {
  readonly type: "text";
  readonly text: string;
}

export interface DecisionUriMediaPart {
  readonly type: DecisionMediaKind;
  readonly uri: string;
  readonly mime_type: string;
}

export interface DecisionInlineMediaPart {
  readonly type: DecisionMediaKind;
  readonly data: string;
  readonly mime_type: string;
}

export type DecisionInputPart =
  | DecisionTextPart
  | DecisionUriMediaPart
  | DecisionInlineMediaPart;

export type DecisionInput = string | readonly DecisionInputPart[];

export interface DecisionRequest {
  readonly model?: string;
  readonly input: DecisionInput;
  readonly questions: Readonly<Record<string, DecisionQuestion>>;
}

export interface NoulAnswer {
  readonly type: "noul";
  readonly noul: number;
  readonly confidence: number;
}

export interface ChoiceAnswer {
  readonly type: "choice";
  readonly choice: string;
  readonly probabilities: Readonly<Record<string, number>>;
  readonly confidence: number;
}

export interface ScoreAnswer {
  readonly type: "score";
  readonly score: number;
  readonly probabilities: Readonly<Record<string, number>>;
  readonly legend?: Readonly<Record<string, string>>;
  readonly confidence: number;
}

export type DecisionAnswer = NoulAnswer | ChoiceAnswer | ScoreAnswer;

export interface DecisionUsage {
  readonly total_tokens: number;
  readonly total_input_tokens: number;
  readonly total_output_tokens: number;
}

export interface DecisionResult {
  readonly answers: Readonly<Record<string, DecisionAnswer>>;
  readonly usage?: DecisionUsage;
}
