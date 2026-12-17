//! Side-effect provider integration for FCO.
//!
//! This module owns the provider handle and provider-message lifecycle. `FCOWorker` remains the
//! owner of sequencing operations and state, including `last_advance`, and advances that frontier
//! only after applying a ready step.

use std::{collections::HashSet, future::Future, pin::Pin};

use lyquor_api::log::LogClass;
use lyquor_primitives::{ChainPos, LyquidID};

use crate::side_effects::{SideEffectProviderHandle, prefill::PrefillAdvanceSubscription, provider::AdvanceSnapshot};

type ProviderFuture = Pin<Box<dyn Future<Output = Event> + Send + 'static>>;

pub(super) enum Event {
    RetryHostedSetUpdate {
        token: u64,
    },
    AdvanceResult {
        token: u64,
        result: Result<AdvanceSnapshot, crate::side_effects::SideEffectProviderError>,
    },
    HostedSetUpdateResult {
        token: u64,
        result: Result<(), crate::side_effects::SideEffectProviderError>,
    },
}

/// A self-contained side effect for the FCO worker to dispatch.
pub(super) enum Action {
    PrepareAdvance {
        token: u64,
        desired_until: ChainPos,
        lyquids: Vec<(LyquidID, ChainPos)>,
    },
    UpdateHostedSet {
        token: u64,
        hosted_lyquids: Vec<LyquidID>,
        until_exclusive: ChainPos,
    },
}

struct PendingQuery {
    token: u64,
    desired_until: ChainPos,
    queried: HashSet<LyquidID>,
}

enum PendingMessage {
    Query(PendingQuery),
    HostedSetUpdate { token: u64 },
}

enum QueryCompletion {
    Ignored,
    NoStep,
    Apply {
        advance_until: ChainPos,
        queried: HashSet<LyquidID>,
    },
}

enum HostedSetCompletion {
    Ignored,
    Acknowledged,
    Retry,
}

enum HostedSetRetry {
    Ignored,
    Cancelled,
    Dispatch(Action),
}

pub(super) enum Outcome {
    Ignored,
    CheckAdvance,
    Apply {
        advance_until: ChainPos,
        inbound_calls: Vec<crate::InboundInterCall>,
        queried: HashSet<LyquidID>,
    },
    Dispatch(Action),
    RetryHostedSetUpdate {
        token: u64,
    },
}

/// Side-effect provider ownership and its single-flight FCO advance protocol.
pub(super) struct Provider {
    handle: SideEffectProviderHandle,
    protocol: AdvanceProtocol,
}

impl Provider {
    pub(super) fn new(handle: SideEffectProviderHandle) -> Self {
        Self {
            handle,
            protocol: AdvanceProtocol::new(),
        }
    }

    pub(super) fn subscribe(&self) -> Option<PrefillAdvanceSubscription> {
        self.handle.subscribe_advance()
    }

    pub(super) fn request(&mut self) {
        self.protocol.request();
    }

    pub(super) fn start_query(
        &mut self, last_advance: ChainPos, next_to_sync: Option<ChainPos>, lyquids: Vec<(LyquidID, ChainPos)>,
    ) -> Option<Action> {
        self.protocol.start_query(last_advance, next_to_sync, lyquids)
    }

    pub(super) fn hosted_set_changed(
        &mut self, hosted_lyquids: Vec<LyquidID>, last_advance: ChainPos,
    ) -> Option<Action> {
        self.protocol
            .hosted_set_changed(self.handle.is_selective_hosting(), hosted_lyquids, last_advance)
    }

    pub(super) fn handle_event(
        &mut self, event: Event, last_advance: ChainPos, hosted_lyquids: Vec<LyquidID>,
    ) -> Outcome {
        match event {
            Event::RetryHostedSetUpdate { token } => match self.protocol.retry_hosted_set_update(
                token,
                self.handle.is_selective_hosting(),
                hosted_lyquids,
                last_advance,
            ) {
                HostedSetRetry::Ignored => Outcome::Ignored,
                HostedSetRetry::Cancelled => Outcome::CheckAdvance,
                HostedSetRetry::Dispatch(action) => Outcome::Dispatch(action),
            },
            Event::AdvanceResult { token, result } => {
                let snapshot = match result {
                    Ok(snapshot) => snapshot,
                    Err(e) => {
                        if self.protocol.fail_query(token) {
                            tracing::warn!(
                                class = %LogClass::NodeExternal,
                                error = ?e,
                                "failed to prepare provider advance snapshot"
                            );
                        }
                        return Outcome::Ignored;
                    }
                };

                match self.protocol.complete_query(token, snapshot.ready_until, last_advance) {
                    QueryCompletion::Ignored => Outcome::Ignored,
                    QueryCompletion::NoStep => Outcome::CheckAdvance,
                    QueryCompletion::Apply { advance_until, queried } => Outcome::Apply {
                        advance_until,
                        inbound_calls: snapshot.inbound_calls,
                        queried,
                    },
                }
            }
            Event::HostedSetUpdateResult { token, result } => match result {
                Ok(()) => match self.protocol.complete_hosted_set_update(token, true) {
                    HostedSetCompletion::Acknowledged => Outcome::CheckAdvance,
                    HostedSetCompletion::Ignored | HostedSetCompletion::Retry => Outcome::Ignored,
                },
                Err(e) => {
                    if !matches!(
                        self.protocol.complete_hosted_set_update(token, false),
                        HostedSetCompletion::Retry
                    ) {
                        return Outcome::Ignored;
                    }
                    tracing::warn!(
                        class = %LogClass::NodeExternal,
                        error = ?e,
                        "failed to update side-effect provider hosted set"
                    );
                    Outcome::RetryHostedSetUpdate { token }
                }
            },
        }
    }

    pub(super) fn action_future(&self, action: Action) -> ProviderFuture {
        let provider = self.handle.clone();
        Box::pin(async move {
            match action {
                Action::PrepareAdvance {
                    token,
                    desired_until,
                    lyquids,
                } => {
                    let result = provider.prepare_advance(lyquids, desired_until).await;
                    Event::AdvanceResult { token, result }
                }
                Action::UpdateHostedSet {
                    token,
                    hosted_lyquids,
                    until_exclusive,
                } => {
                    let result = provider.update_hosted_set(hosted_lyquids, until_exclusive).await;
                    Event::HostedSetUpdateResult { token, result }
                }
            }
        })
    }
}

/// Provider-protocol state with no access to the FCO worker or its sequencing state.
struct AdvanceProtocol {
    requested: bool,
    next_token: u64,
    pending: Option<PendingMessage>,
}

impl AdvanceProtocol {
    fn new() -> Self {
        Self {
            requested: false,
            next_token: 0,
            pending: None,
        }
    }

    fn request(&mut self) {
        self.requested = true;
    }

    fn allocate_token(&mut self) -> u64 {
        let token = self.next_token;
        self.next_token = self.next_token.saturating_add(1);
        token
    }

    /// Start a provider query from a current, worker-owned snapshot.
    fn start_query(
        &mut self, last_advance: ChainPos, next_to_sync: Option<ChainPos>, lyquids: Vec<(LyquidID, ChainPos)>,
    ) -> Option<Action> {
        if self.pending.is_some() || !self.requested {
            return None;
        }
        let next_to_sync = next_to_sync?;
        let desired_until = std::cmp::max(next_to_sync, last_advance);
        let token = self.allocate_token();
        self.pending = Some(PendingMessage::Query(PendingQuery {
            token,
            desired_until,
            queried: lyquids.iter().map(|(id, _)| *id).collect(),
        }));
        self.requested = false;
        Some(Action::PrepareAdvance {
            token,
            desired_until,
            lyquids,
        })
    }

    fn take_query(&mut self, token: u64) -> Option<PendingQuery> {
        let Some(PendingMessage::Query(query)) = self.pending.as_ref() else {
            return None;
        };
        if query.token != token {
            return None;
        }
        match self.pending.take() {
            Some(PendingMessage::Query(query)) => Some(query),
            _ => unreachable!("matched pending query changed before take"),
        }
    }

    /// Validate a provider result against the worker's current frontier.
    ///
    /// The returned frontier is a candidate only. The worker advances `last_advance` after it has
    /// applied the corresponding ready step.
    fn complete_query(&mut self, token: u64, ready_until: ChainPos, last_advance: ChainPos) -> QueryCompletion {
        let Some(PendingQuery {
            desired_until, queried, ..
        }) = self.take_query(token)
        else {
            return QueryCompletion::Ignored;
        };
        let advance_until = std::cmp::min(desired_until, ready_until);
        if advance_until >= last_advance && (advance_until > last_advance || desired_until == last_advance) {
            QueryCompletion::Apply { advance_until, queried }
        } else {
            QueryCompletion::NoStep
        }
    }

    fn fail_query(&mut self, token: u64) -> bool {
        self.take_query(token).is_some()
    }

    /// Invalidate current work, latch another advance, and optionally gate it on a hosted-set update.
    fn hosted_set_changed(
        &mut self, selective_hosting: bool, hosted_lyquids: Vec<LyquidID>, last_advance: ChainPos,
    ) -> Option<Action> {
        self.pending = None;
        self.request();
        if !selective_hosting {
            return None;
        }

        let token = self.allocate_token();
        self.pending = Some(PendingMessage::HostedSetUpdate { token });
        Some(Action::UpdateHostedSet {
            token,
            hosted_lyquids,
            until_exclusive: last_advance,
        })
    }

    fn complete_hosted_set_update(&mut self, token: u64, succeeded: bool) -> HostedSetCompletion {
        if !matches!(
            self.pending,
            Some(PendingMessage::HostedSetUpdate { token: current }) if current == token
        ) {
            return HostedSetCompletion::Ignored;
        }
        if succeeded {
            self.pending = None;
            HostedSetCompletion::Acknowledged
        } else {
            HostedSetCompletion::Retry
        }
    }

    /// Rebuild a hosted-set update from current worker-owned state for a delayed retry.
    fn retry_hosted_set_update(
        &mut self, token: u64, selective_hosting: bool, hosted_lyquids: Vec<LyquidID>, last_advance: ChainPos,
    ) -> HostedSetRetry {
        if !matches!(
            self.pending,
            Some(PendingMessage::HostedSetUpdate { token: current }) if current == token
        ) {
            return HostedSetRetry::Ignored;
        }
        if !selective_hosting {
            self.pending = None;
            return HostedSetRetry::Cancelled;
        }
        HostedSetRetry::Dispatch(Action::UpdateHostedSet {
            token,
            hosted_lyquids,
            until_exclusive: last_advance,
        })
    }
}
