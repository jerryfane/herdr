use serde::{Deserialize, Serialize};

/// A code, address or key typed by the user. Its `Debug` form hides the value.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(transparent)]
pub struct SigninSecret(pub String);

impl std::fmt::Debug for SigninSecret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SigninSecret(..)")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentSigninStartParams {
    pub target: String,
    /// An `id` from `agent.signin.options`.
    pub provider: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentSigninSubmitParams {
    pub target: String,
    /// The `id` of the running sign-in.
    pub signin_id: String,
    /// What `input` asks for. Herdr passes it to the agent's own login and
    /// neither stores, logs nor returns it.
    pub value: SigninSecret,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentSigninCancelParams {
    pub target: String,
    /// The `id` of the running sign-in.
    pub signin_id: String,
}

/// How a sign-in usually goes. It says what to show in a list; `AgentSignin`
/// says what a running sign-in really needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentSigninKind {
    /// Sign in on a web page that then opens an address on the server itself.
    Browser,
    /// Type a short code on a web page, from any device.
    Code,
    /// Paste an API key.
    Key,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentSigninProvider {
    pub id: String,
    pub name: String,
    pub kind: AgentSigninKind,
    /// One of the few choices to show first.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub suggested: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentSigninState {
    /// The user has to do something: open `url`, type `user_code` there, or
    /// submit what `input` asks for.
    Waiting,
    /// Nothing to do for the user right now.
    Working,
    /// The login is stored. The agent picks it up by itself.
    Done,
    /// It is over; `error` says why. Start again for another try.
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentSigninInputKind {
    /// The address the browser ended on, or the code the page shows.
    Code,
    /// An API key. Hide it while it is typed.
    Key,
    /// Anything else; show `prompt`.
    Text,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentSigninInput {
    pub kind: AgentSigninInputKind,
    /// The login's own English wording.
    pub prompt: String,
    /// The last value did not fit, so the login asks for the same again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub retry: bool,
}

/// The local address the web page opens at the end of the sign-in. The login
/// listens there on the server only. An app on another device can listen on the
/// same port and submit the full address it receives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentSigninCallback {
    pub port: u16,
    pub path: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentSigninErrorCode {
    /// The sign-in failed after the user submitted something.
    Rejected,
    /// The sign-in failed before the user submitted anything.
    Failed,
    /// Cancelled, or replaced by a newer sign-in.
    Cancelled,
    /// Nobody finished it in time.
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentSigninError {
    pub code: AgentSigninErrorCode,
    /// The login's own English wording, without what the user submitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct AgentSignin {
    pub id: String,
    pub provider: String,
    pub state: AgentSigninState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<AgentSigninInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback: Option<AgentSigninCallback>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<AgentSigninError>,
}
