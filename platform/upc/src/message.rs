use http::HeaderMap;
use http_body_util::{BodyExt, Full};
use hyper::{body::Body, header::HeaderName};
use lyquor_primitives::hex::{self, FromHex};
use lyquor_primitives::{Bytes, LyquidID, LyquidNumber};
use parking_lot::Mutex;
use std::sync::Arc;
use std::{fmt, str::FromStr};
use thiserror::Error;
use tokio::time::Duration;

/// Default UPC procedure timeout in seconds.
pub const UPC_PROCEDURE_TIMEOUT_DEFAULT: u64 = 10;
/// Per-request metadata carried by the UPC transport.
pub type ContextHeaders = HeaderMap;
const UPC_HEADER_CONTEXT_PREFIX: &str = "upc-ctx-";

macro_rules! wrap_context_header {
    ($key:expr) => {
        format!("{}{}", UPC_HEADER_CONTEXT_PREFIX, $key)
    };
}

macro_rules! is_context_header {
    ($key:expr) => {
        $key.starts_with(UPC_HEADER_CONTEXT_PREFIX)
    };
}

macro_rules! unwrap_context_header {
    ($key:expr) => {{
        if $key.starts_with(UPC_HEADER_CONTEXT_PREFIX) {
            Some(&$key[UPC_HEADER_CONTEXT_PREFIX.len()..])
        } else {
            None
        }
    }};
}

/// Errors returned while parsing or serializing UPC wire messages.
#[derive(Error, Debug, PartialEq, Eq)]
pub enum MessageError {
    #[error("failed to parse path (lyquid id and method)")]
    PathError,
    #[error("failed to parse status")]
    StatusError,
    #[error("failed to parse header")]
    HeaderError,
    #[error("failed to encode/decode object")]
    CodecError,
    #[error("unknown error")]
    Unknown,
}

/// Wire status encoded in UPC responses.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum Status {
    /// The callee completed successfully.
    Ok = 0,
    /// The request was cancelled.
    Cancelled = 1,
    /// The request timed out.
    Timeout = 2,
    /// The status code is unknown to this implementation.
    Unknown = 3,
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", *self as u32)
    }
}

impl FromStr for Status {
    type Err = MessageError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.parse::<u32>() {
            Ok(status) => Ok(Self::from(status)),
            Err(_) => Err(MessageError::HeaderError),
        }
    }
}

impl From<u32> for Status {
    fn from(x: u32) -> Self {
        match x {
            0 => Self::Ok,
            1 => Self::Cancelled,
            2 => Self::Timeout,
            _ => Self::Unknown,
        }
    }
}

/// The objects of structs that implement this trait can be serialized/deserialized and transmitted
/// over the network without losing the type information (as a tag, and checked by `as_any`) at the
/// destination.
#[typetag::serde(tag = "type")]
pub trait TypeTagged: Send + Sync {
    /// Return the concrete value as `Any` for downcasting after dynamic decode.
    fn as_any(&self) -> &dyn std::any::Any;
}

enum RemoteObjInner {
    Encoded(Bytes),
    Decoded(Arc<dyn TypeTagged>),
    Both(Bytes, Arc<dyn TypeTagged>),
}

/// Used for messages/data transmitted through network/IPC. It lazily encodes/decodes the data
/// which minimized the unncessary computation/copy of the data (at most one encode/decode per
/// instance).
#[derive(Clone)]
pub struct RemoteObj(Arc<Mutex<RemoteObjInner>>);

impl std::fmt::Debug for RemoteObj {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let inner = self.0.lock();
        match &*inner {
            RemoteObjInner::Encoded(bytes) => write!(f, "RemoteObj(encoded: {:?})", bytes.len()),
            RemoteObjInner::Decoded(obj) => write!(f, "RemoteObj(decoded: {:?})", obj.as_any()),
            RemoteObjInner::Both(bytes, obj) => {
                write!(f, "RemoteObj(both: {:?}, encoded: {:?})", obj.as_any(), bytes.len())
            }
        }
    }
}

impl RemoteObj {
    /// Create a remote object from already encoded bytes.
    #[inline(always)]
    pub fn from_encoded(raw: Bytes) -> Self {
        Self(Arc::new(Mutex::new(RemoteObjInner::Encoded(raw))))
    }

    /// Create a remote object from a typed value.
    #[inline(always)]
    pub fn from_decoded<T: TypeTagged + 'static>(obj: T) -> Self {
        Self(Arc::new(Mutex::new(RemoteObjInner::Decoded(Arc::new(obj)))))
    }

    /// Return encoded bytes, encoding the typed object lazily if needed.
    #[inline]
    pub fn to_encoded(&self) -> Bytes {
        use RemoteObjInner::*;
        let mut inner = self.0.lock();
        match &mut *inner {
            Encoded(bytes) | Both(bytes, _) => bytes.clone(),
            Decoded(obj) => {
                let bytes: Bytes = lyquor_primitives::encode_object::<dyn TypeTagged>(obj.as_ref()).into();
                *inner = Both(bytes.clone(), obj.clone());
                bytes
            }
        }
    }

    /// Return the typed object, decoding the bytes lazily if needed.
    #[inline]
    pub fn to_decoded(&self) -> Option<Arc<dyn TypeTagged>> {
        use RemoteObjInner::*;
        let mut inner = self.0.lock();
        match &mut *inner {
            Encoded(bytes) => {
                let obj: Arc<dyn TypeTagged> = lyquor_primitives::decode_object::<Box<dyn TypeTagged>>(bytes)?.into();
                *inner = Both(bytes.clone(), obj.clone());
                Some(obj)
            }
            Decoded(obj) | Both(_, obj) => Some(obj.clone()),
        }
    }

    /// Return encoded bytes only when this object already has an encoded representation.
    #[inline]
    pub fn as_encoded(&self) -> Option<Bytes> {
        use RemoteObjInner::*;
        let mut inner = self.0.lock();
        match &mut *inner {
            Encoded(bytes) | Both(bytes, _) => Some(bytes.clone()),
            _ => None,
        }
    }
}

/// UPC method name.
pub type Method = String;

/// Bundle of metadata required to initiate a UPC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallHeader {
    /// The LyquidID of the callee
    pub lyquid: LyquidID,

    /// Method to be called.
    pub method: Method,

    /// The LyquidNumber to pass to the callee, if None, the callee will use the latest number.
    pub number: Option<LyquidNumber>,

    /// Optional group suffix for UPC calls (e.g., "custom::path").
    pub group: Option<String>,

    /// Lyquid execution time limit on caller. Default is lyquor_upc::message::UPC_PROCEDURE_TIMEOUT_DEFAULT.
    pub timeout: Duration,

    /// Context headers. Each header name is prefixed with `upc-ctx-` on the wire to separate it
    /// from transport headers.
    pub context: Option<HeaderMap>,
}

impl CallHeader {
    fn to_request_builder(&self) -> http::request::Builder {
        let mut builder = http::Request::builder()
            .method(http::Method::POST)
            .uri(self.to_path())
            .header("lyquid-timeout", self.timeout.as_secs())
            .header("content-type", "application/lyquor-upc");

        if let Some(number) = self.number {
            builder = builder.header("lyquid-number", u64::from(number));
        }

        if let Some(ctx) = &self.context {
            let header = builder.headers_mut().unwrap();
            for (k, v) in ctx {
                let processed_key = wrap_context_header!(k);
                match HeaderName::from_str(processed_key.as_str()) {
                    Ok(key) => {
                        header.insert(key, v.clone());
                    }
                    _ => {
                        tracing::trace!(header_name = ?k, header_value = ?v, "invalid UPC request context header");
                    }
                }
            }
        }

        builder
    }

    fn to_response_builder(&self) -> http::response::Builder {
        let mut builder = http::Response::builder()
            .status(http::StatusCode::OK)
            .header("content-type", "application/lyquor-upc");

        if let Some(number) = self.number {
            builder = builder.header("lyquid-number", u64::from(number));
        }

        if let Some(ctx) = &self.context {
            let header = builder.headers_mut().unwrap();
            for (k, v) in ctx {
                let processed_key = wrap_context_header!(k);
                match HeaderName::from_str(processed_key.as_str()) {
                    Ok(key) => {
                        header.insert(key, v.clone());
                    }
                    _ => {
                        tracing::trace!(header_name = ?k, header_value = ?v, "invalid UPC response context header");
                    }
                }
            }
        }

        builder
    }

    fn from_incoming_request<T>(req: &http::Request<T>) -> Result<Self, MessageError> {
        let headers = req.headers();
        let ctype = headers
            .get("content-type")
            .ok_or(MessageError::HeaderError)?
            .to_str()
            .map_err(|_| MessageError::HeaderError)?;
        match ctype {
            "application/lyquor-upc" => (),
            _ => return Err(MessageError::HeaderError),
        }

        let mut res = Self::from_path(req.uri().path())?;

        let number_header = headers.get("lyquid-number");
        res.number = match number_header {
            Some(v) => Some(
                v.to_str()
                    .map_err(|_| MessageError::HeaderError)?
                    .parse()
                    .map_err(|_| MessageError::HeaderError)?,
            ),
            None => None,
        };

        let timeout = headers
            .get("lyquid-timeout")
            .and_then(|val| val.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(UPC_PROCEDURE_TIMEOUT_DEFAULT);
        res.timeout = Duration::from_secs(timeout);

        let mut context = HeaderMap::new();
        for (k, v) in headers {
            if !is_context_header!(k.as_str()) {
                continue;
            }
            let Some(real_key) = unwrap_context_header!(k.as_str()).and_then(|s| HeaderName::from_str(s).ok()) else {
                continue;
            };

            context.insert(real_key, v.clone());
        }

        if !context.is_empty() {
            res.context = Some(context);
        } else {
            res.context = None;
        }

        Ok(res)
    }

    fn from_path(path: &str) -> Result<Self, MessageError> {
        let mut parts = path.split('/');
        let _ = parts.next().ok_or(MessageError::PathError)?;
        let lyquid =
            LyquidID::from_hex(parts.next().ok_or(MessageError::PathError)?).map_err(|_| MessageError::PathError)?;
        let method = parts.next_back().ok_or(MessageError::PathError)?.to_string();
        let group = parts.next_back().map(|s| s.replace('.', "::"));
        if parts.next().is_none() {
            Ok(Self {
                lyquid,
                method,
                number: None,
                group,
                timeout: Duration::from_secs(UPC_PROCEDURE_TIMEOUT_DEFAULT),
                context: None,
            })
        } else {
            Err(MessageError::PathError)
        }
    }

    fn to_path(&self) -> String {
        match &self.group {
            Some(g) => format!("/{}/{}/{}", hex::encode(self.lyquid), g.replace("::", "."), self.method),
            None => format!("/{}/{}", hex::encode(self.lyquid), self.method),
        }
    }
}

/// UPC request wire object.
#[derive(Clone)]
pub struct Request {
    /// Parsed call header.
    pub header: CallHeader,
    /// Request payload.
    pub input: RemoteObj,
}

impl TryFrom<Request> for http::Request<Full<Bytes>> {
    type Error = MessageError;

    fn try_from(req: Request) -> Result<Self, Self::Error> {
        let body = req.input.to_encoded();
        req.header
            .to_request_builder()
            .header("content-length", body.len())
            .body(Full::new(body))
            .map_err(|_| MessageError::Unknown)
    }
}

impl Request {
    /// Parse an HTTP request into a UPC request.
    pub async fn parse<B: Body>(req: http::Request<B>) -> Result<Self, MessageError> {
        let header = CallHeader::from_incoming_request(&req)?;
        let body = req
            .into_body()
            .collect()
            .await
            .map_err(|_| MessageError::CodecError)?
            .to_bytes();
        let input = RemoteObj::from_encoded(body);
        Ok(Self { header, input })
    }
}

/// UPC response wire object.
#[derive(Clone)]
pub struct Response {
    /// Header copied from the request.
    pub header: CallHeader,
    /// Wire status returned by the callee side.
    pub status: Status,
    /// Optional response payload.
    pub output: Option<RemoteObj>,
}

impl TryFrom<Response> for http::Response<Full<Bytes>> {
    type Error = MessageError;

    fn try_from(resp: Response) -> Result<Self, Self::Error> {
        let body = match resp.output {
            Some(obj) => obj.to_encoded(),
            None => Bytes::from(""),
        };
        resp.header
            .to_response_builder()
            .header("upc-status", resp.status.to_string())
            .header("content-length", body.len())
            .body(Full::new(body))
            .map_err(|_| MessageError::Unknown)
    }
}

impl Response {
    /// Parse an HTTP response into a UPC response using the original request header.
    pub async fn parse(resp: http::Response<hyper::body::Incoming>, header: CallHeader) -> Result<Self, MessageError> {
        let status = resp
            .headers()
            .get("upc-status")
            .ok_or(MessageError::HeaderError)?
            .to_str()
            .map_err(|_| MessageError::HeaderError)?
            .parse()
            .map_err(|_| MessageError::HeaderError)?;
        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|_| MessageError::CodecError)?
            .to_bytes();
        let output = if body.is_empty() {
            None
        } else {
            Some(RemoteObj::from_encoded(body))
        };
        Ok(Self { header, status, output })
    }
}
