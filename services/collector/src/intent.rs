//! Intent capture: every prompt asks the model to open its answer with the user intent it
//! inferred. The MessageDisplay Hook hides that line from the user and sends it as an Intent event
//! in the SubGraph of the prompt, apart from the message, so only the engine keeps it.

use withhuman_common::language::Text;

/// Added to every prompt through the UserPromptSubmit Hook. The model reads the prompt in the
/// light of the whole session, so a prompt that points back at earlier turns ("do 1 and 2")
/// gets a clear intent, and states the user's goal rather than its own next step: Calls are
/// judged against the line, and a narrow step would turn ordinary work away.
/// The line must come before the first tool call so the Decision Module can judge the turn's
/// calls against it, and it comes once per prompt: an agent that writes every pass of its tool
/// loop as an answer of its own (Antigravity) read "every reply" as every pass, and restated
/// the line after each tool result.
pub const INTENT_INSTRUCTION: Text = Text {
    ko: "도구를 호출하기 전에 먼저, 이번 프롬프트에 대한 첫 응답의 첫 줄에 [의도] ... 형식으로 \
사용자가 이번 프롬프트로 최종적으로 원하는 것을 사용자 입장에서 쓸 것. 네가 할 일이나 계획이 아니라 사용자의 목표를 쓸 것 \
(좋은 예: \"[의도] 크롬 확장 프로그램을 무료+프리미엄 모델로 바꿔 판매하고 싶음\", \
나쁜 예: \"[의도] 먼저 결제 대행사를 조사하겠습니다\"). \
프롬프트가 앞선 대화를 가리키면(\"응\", \"계속해\" 등) 세션 전체 맥락을 근거로 파악하고, 짧은 프롬프트도 예외 없이 프롬프트마다 쓸 것. \
첫 응답이 바로 도구를 호출할 때도 이 줄을 먼저 쓸 것. 이 줄은 프롬프트마다 한 번만 쓰고, \
도구 결과를 받은 뒤 이어지는 응답에는 다시 쓰지 말 것. 모호하면 가장 그럴듯한 해석과 확신도를 함께 쓸 것.",
    en: "Before you call any tool, open your first reply to this prompt with one line of the form \
[Intent] ... that states, from the user's point of view, what the user ultimately wants from this prompt. State the user's goal, not your task or plan \
(good: \"[Intent] Wants to sell the Chrome extension on a free + premium model\", \
bad: \"[Intent] First I will look into payment providers\"). \
When the prompt points back at the conversation (\"yes\", \"go on\"), work it out from the whole session, and write the line for every prompt, short ones included. \
Write it first even when the first reply goes straight to a tool call. Write it only once per prompt, \
not again in the replies that follow tool results. If the prompt is ambiguous, give the most likely reading and how sure you are. \
Write the intent in the user's language.",
};

/// Why the first Call of a turn that stated no intent is turned back. The agent writes the line
/// and calls the tool again.
pub const INTENT_REQUIRED: Text = Text {
    ko: "이번 프롬프트에 대한 [의도] 줄이 아직 없습니다. 응답 첫 줄에 \
[의도] ... 형식으로 세션 전체 맥락을 근거로 사용자가 최종적으로 원하는 것을 사용자 입장에서 쓴 다음, \
같은 도구 호출을 다시 할 것.",
    en: "This prompt has no [Intent] line yet. Open your reply with one line of the form \
[Intent] ... that states, from the user's point of view and in the light of the whole session, what the user ultimately wants, \
then make the same tool call again.",
};

/// Added to a tool result while the turn still states no intent, so the model opens its next
/// reply with the line. Hook context reaches the model only, unlike a denied Call's reason. It
/// stays in the conversation after the line is written, so it says the line is wanted once.
pub const INTENT_REMINDER: Text = Text {
    ko: "이번 프롬프트에 대한 [의도] 줄이 아직 없습니다. 다음 응답 첫 줄에 \
[의도] ... 형식으로 세션 전체 맥락을 근거로 사용자가 최종적으로 원하는 것을 사용자 입장에서 쓸 것. \
이 줄은 한 번만 쓰고 그 뒤 응답에는 다시 쓰지 말 것.",
    en: "This prompt has no [Intent] line yet. Open your next reply with one line of the form \
[Intent] ... that states, from the user's point of view and in the light of the whole session, what the user ultimately wants. \
Write it only once, not again in the replies after that.",
};
