// ============================================================================================== //
//                          ..::-----::..                                                         //
//                    ..::--=============--::..                     CREDITS (XCR)                 //
//              ..::--=========================--::..               ----------------------------- //
//        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  //
//  ..::--==================-------------==================--::..                                 //
// :==================-------------------------==================:  INTEGRITY                     //
// :==============---------------------------------==============:  INNOVATION                    //
// :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           //
// :=========--------###---------------------###--------=========:                                //
// :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      //
// :=========--------#####-----------------#####--------=========:  Apache-2.0                    //
// :=================#####=================#####=================:  Copyright (c) 2026 Credits    //
// :---------======###############################======---------:                                //
// :---------======###############################======---------:  ----------------------------- //
// :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci //
// :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy //
//  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe //
//  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs //
//  :----------=============######+######=============----------:   xgdo xgfu                     //
//   :----------=============###########=============----------:    ----------------------------- //
//    :----------=============#########=============----------:                                   //
//     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  //
//      :-----------============#####============-----------:                                     //
//        :-----------===========###===========-----------:                                       //
//         :------------==========#==========------------:                                        //
//           :-------------===============-------------:                                          //
//             ::---------------=====---------------::                                            //
//                ::-------------------------------::                                             //
//                   ::-------------------------::                                                //
//                       :::---------------:::                                                    //
//                            :::::::::::                                                         //
// ============================================================================================== //

//! `wire_table!`: one line per message, from which the encoder, decoder and size are generated.
//!
//! ```text
//! wire_table! {
//!     NodeRpcRequest, delegates(encode_request, decode_request, request_size_hint);
//!     1 => GetStatus,
//!     3 => GetAccount { address: Addr },
//!     5 => Error(message: Str(65_535)),
//!     9 => Page { page: U32, total_pages: U32 } if page < total_pages,
//!     120..=123 => [RegisterGuardianKey, GetGuardianKey] via crate::rpc_family_guardian,
//! }
//! ```
//!
//! Each line is `tag => Variant { field: codec, ... }`, with fields in wire order. The codecs
//! are in [`crate::wire`] and `xcr_contracts::wire`. A message is its tag byte followed by its
//! fields, and a decode must consume the input exactly. A line may end with `if condition`, a
//! rule that ties fields together: a message that breaks it is refused.
//!
//! A message whose layout does not fit a list of fields is written by hand in its own module
//! and named with `via`; that module provides the three `delegates` functions.
//!
//! By default, a legacy delegate `decode(tag, &[u8]) -> Option<T>` has no output cursor, so
//! `decode_from` advances `*pos` to `bytes.len()` (consuming everything left in the slice).
//! Do **not** embed a legacy delegated variant as a non-final field in a multi-message buffer.
//! To advance `*pos` by only the exact bytes consumed, supply a cursor-based delegate hook
//! `fn(tag: u8, bytes: &[u8], pos: &mut usize) -> Option<T>` (entered with `*pos` pointing at
//! the tag byte) either per arm with `via module { decode_from: decode_from_fn },` or
//! table-wide with `delegates(encode_fn, decode_fn, hint_fn, decode_from_fn);`.
//!
//! The macro expands, in the calling module, to:
//! - `size_hint(&T) -> usize`, the exact encoded length for table messages;
//! - `encode_into(&T, &mut Vec<u8>)`;
//! - `try_encode_into(&T, &mut Vec<u8>) -> Result<(), WireError>`, non-panicking with rollback;
//! - `try_encode(&T) -> Result<Vec<u8>, WireError>`, non-panicking convenience encoder;
//! - `decode(&[u8]) -> Option<T>`, which must consume the input exactly;
//! - `decode_from(&[u8], &mut usize) -> Option<T>`, which reads one message and moves on;
//! - `TAGS`, each table message's tag and name;
//! - `samples(mode)`, one generated value of every table message.

#[macro_export]
macro_rules! wire_table {
    (
        $ty:ident, delegates($enc:ident, $dec:ident, $hint:ident);
        $($rest:tt)*
    ) => {
        $crate::wire_table!(@collect $ty ($enc $dec $hint () ()) [] [] $($rest)*);
    };
    (
        $ty:ident, delegates($enc:ident, $dec:ident, $hint:ident, $dec_from:ident);
        $($rest:tt)*
    ) => {
        $crate::wire_table!(@collect $ty ($enc $dec $hint ($dec_from) ()) [] [] $($rest)*);
    };
    (
        $ty:ident, delegates($enc:ident, $dec:ident, $hint:ident, try_encode: $try_enc:ident);
        $($rest:tt)*
    ) => {
        $crate::wire_table!(@collect $ty ($enc $dec $hint () ($try_enc)) [] [] $($rest)*);
    };
    (
        $ty:ident, delegates($enc:ident, $dec:ident, $hint:ident, $dec_from:ident, try_encode: $try_enc:ident);
        $($rest:tt)*
    ) => {
        $crate::wire_table!(@collect $ty ($enc $dec $hint ($dec_from) ($try_enc)) [] [] $($rest)*);
    };

    // tag => Variant { field: codec, ... },
    (@collect $ty:ident $d:tt [$($n:tt)*] [$($c:tt)*]
        $tag:literal => $v:ident { $($f:ident : $codec:expr),* $(,)? }, $($rest:tt)*
    ) => {
        $crate::wire_table!(@collect $ty $d
            [$($n)* [$tag $v ({ $($f),* }) () $(($f $codec))*]] [$($c)*] $($rest)*);
    };
    // tag => Variant { field: codec, ... } if condition,
    (@collect $ty:ident $d:tt [$($n:tt)*] [$($c:tt)*]
        $tag:literal => $v:ident { $($f:ident : $codec:expr),* $(,)? } if $rule:expr, $($rest:tt)*
    ) => {
        $crate::wire_table!(@collect $ty $d
            [$($n)* [$tag $v ({ $($f),* }) ($rule) $(($f $codec))*]] [$($c)*] $($rest)*);
    };
    // tag => Variant(binding: codec, ...),
    (@collect $ty:ident $d:tt [$($n:tt)*] [$($c:tt)*]
        $tag:literal => $v:ident ( $($f:ident : $codec:expr),* $(,)? ), $($rest:tt)*
    ) => {
        $crate::wire_table!(@collect $ty $d
            [$($n)* [$tag $v (( $($f),* )) () $(($f $codec))*]] [$($c)*] $($rest)*);
    };
    // tag => Variant,
    (@collect $ty:ident $d:tt [$($n:tt)*] [$($c:tt)*]
        $tag:literal => $v:ident, $($rest:tt)*
    ) => {
        $crate::wire_table!(@collect $ty $d [$($n)* [$tag $v () ()]] [$($c)*] $($rest)*);
    };
    // tags => [Variant, ...] via module { decode_from: decode_from_fn, try_encode: try_enc_fn },
    (@collect $ty:ident $d:tt [$($n:tt)*] [$($c:tt)*]
        $tags:pat => [$($v:ident),+ $(,)?] via $path:path { decode_from: $dec_from:ident, try_encode: $try_enc:ident $(,)? }, $($rest:tt)*
    ) => {
        $crate::wire_table!(@collect $ty $d [$($n)*] [$($c)* [($tags) ($path) (cursor $dec_from) (try $try_enc) $($v)+]] $($rest)*);
    };
    // tags => [Variant, ...] via module { try_encode: try_enc_fn },
    (@collect $ty:ident $d:tt [$($n:tt)*] [$($c:tt)*]
        $tags:pat => [$($v:ident),+ $(,)?] via $path:path { try_encode: $try_enc:ident $(,)? }, $($rest:tt)*
    ) => {
        $crate::wire_table!(@collect $ty $d [$($n)*] [$($c)* [($tags) ($path) (default) (try $try_enc) $($v)+]] $($rest)*);
    };
    // tags => [Variant, ...] via module { decode_from: decode_from_fn },
    (@collect $ty:ident $d:tt [$($n:tt)*] [$($c:tt)*]
        $tags:pat => [$($v:ident),+ $(,)?] via $path:path { decode_from: $dec_from:ident $(,)? }, $($rest:tt)*
    ) => {
        $crate::wire_table!(@collect $ty $d [$($n)*] [$($c)* [($tags) ($path) (cursor $dec_from) (default) $($v)+]] $($rest)*);
    };
    // tags => [Variant, ...] via module,
    (@collect $ty:ident $d:tt [$($n:tt)*] [$($c:tt)*]
        $tags:pat => [$($v:ident),+ $(,)?] via $path:path, $($rest:tt)*
    ) => {
        $crate::wire_table!(@collect $ty $d [$($n)*] [$($c)* [($tags) ($path) (default) (default) $($v)+]] $($rest)*);
    };

    (@try_encode_delegate
        $cpath:path, (try $try_enc:ident), ($enc:ident $default_try_enc:tt),
        $message:ident, $out:ident
    ) => {{
        use $cpath as delegate;
        let start = $out.len();
        if let Err(err) = delegate::$try_enc($message, $out) {
            $out.truncate(start);
            return Err(err);
        }
        Ok(())
    }};
    (@try_encode_delegate
        $cpath:path, (default), ($enc:ident ($try_enc:ident)),
        $message:ident, $out:ident
    ) => {{
        use $cpath as delegate;
        let start = $out.len();
        if let Err(err) = delegate::$try_enc($message, $out) {
            $out.truncate(start);
            return Err(err);
        }
        Ok(())
    }};
    (@try_encode_delegate
        $cpath:path, (default), ($enc:ident ()),
        $message:ident, $out:ident
    ) => {{
        use $cpath as delegate;
        delegate::$enc($message, $out);
        Ok(())
    }};

    (@decode_from_delegate
        $cpath:path, (cursor $dec_from:ident), ($dec:ident $default_dec_from:tt),
        $tag:ident, $bytes:ident, $pos:ident, $start:ident
    ) => {{
        use $cpath as delegate;
        *$pos = $start;
        let message = delegate::$dec_from($tag, $bytes, $pos)?;
        if *$pos <= $start || *$pos > $bytes.len() {
            return None;
        }
        Some(message)
    }};
    (@decode_from_delegate
        $cpath:path, (default), ($dec:ident ($dec_from:ident)),
        $tag:ident, $bytes:ident, $pos:ident, $start:ident
    ) => {{
        use $cpath as delegate;
        *$pos = $start;
        let message = delegate::$dec_from($tag, $bytes, $pos)?;
        if *$pos <= $start || *$pos > $bytes.len() {
            return None;
        }
        Some(message)
    }};
    (@decode_from_delegate
        $cpath:path, (default), ($dec:ident ()),
        $tag:ident, $bytes:ident, $pos:ident, $start:ident
    ) => {{
        use $cpath as delegate;
        // Legacy slice delegate has no output cursor; it consumes the remainder of `bytes`.
        let message = delegate::$dec($tag, &$bytes[$start..])?;
        *$pos = $bytes.len();
        Some(message)
    }};

    (@decode_whole $cpath:path, (cursor $dec_from:ident), $dec:ident, $tag:ident, $bytes:ident) => {{
        use $cpath as delegate;
        let mut pos = 0usize;
        let message = delegate::$dec_from($tag, $bytes, &mut pos)?;
        (pos == $bytes.len()).then_some(message)
    }};
    (@decode_whole $cpath:path, (default), $dec:ident, $tag:ident, $bytes:ident) => {{
        use $cpath as delegate;
        delegate::$dec($tag, $bytes)
    }};

    (@eval_rule ()) => {
        true
    };
    (@eval_rule ($rule:expr)) => {
        $rule
    };

    (@check_encode_rule () $(($f:ident))*) => {};
    (@check_encode_rule ($rule:expr) $(($f:ident))*) => {{
        #[allow(unused_imports)]
        use $crate::wire::{IntoRuleBindingCopy as _, IntoRuleBindingRef as _};
        $(let $f = $crate::wire::CopyOrRef($f).rule_binding();)*
        let allowed: bool = $rule;
        if !allowed {
            return Err($crate::wire::WireError::InvalidStructure);
        }
    }};

    (@collect $ty:ident ($enc:ident $dec:ident $hint:ident $default_dec_from:tt $default_try_enc:tt)
        [$([$tag:literal $v:ident ($($shape:tt)?) ($($rule:expr)?) $(($f:ident $codec:expr))*])*]
        [$([($ctags:pat) ($cpath:path) $mode:tt $enc_mode:tt $($cv:ident)+])*]
    ) => {
        /// Encoded length. Exact for table messages; hand-written modules give their own.
        #[allow(dead_code)]
        pub(crate) fn size_hint(message: &$ty) -> usize {
            match message {
                $($ty::$v $($shape)? => 1 $(+ $crate::wire::Codec::len(&$codec, $f))*,)*
                $($($ty::$cv { .. })|+ => {
                    use $cpath as delegate;
                    delegate::$hint(message)
                })*
            }
        }

        #[allow(dead_code)]
        pub(crate) fn encode_into(message: &$ty, out: &mut Vec<u8>) {
            out.reserve(size_hint(message));
            match message {
                $($ty::$v $($shape)? => {
                    out.push($tag);
                    $($crate::wire::Codec::put(&$codec, $f, out);)*
                })*
                $($($ty::$cv { .. })|+ => {
                    use $cpath as delegate;
                    delegate::$enc(message, out)
                })*
            }
        }

        /// Fallible, non-panicking version of [`encode_into`] that rolls back `out` on error.
        #[allow(dead_code, unused_variables)]
        pub(crate) fn try_encode_into(
            message: &$ty,
            out: &mut Vec<u8>,
        ) -> Result<(), $crate::wire::WireError> {
            let start = out.len();
            match message {
                $($ty::$v $($shape)? => {
                    $crate::wire_table!(@check_encode_rule ($($rule)?) $(($f))*);
                    out.push($tag);
                    $(if let Err(err) = $crate::wire::Codec::try_put(&$codec, $f, out) {
                        out.truncate(start);
                        return Err(err);
                    })*
                    Ok(())
                })*
                $($($ty::$cv { .. })|+ => {
                    let res = $crate::wire_table!(
                        @try_encode_delegate $cpath, $enc_mode, ($enc $default_try_enc),
                        message, out
                    );
                    if res.is_err() {
                        out.truncate(start);
                    }
                    res
                })*
            }
        }

        /// Fallible, non-panicking convenience encoder returning a newly allocated wire buffer.
        #[allow(dead_code)]
        pub(crate) fn try_encode(message: &$ty) -> Result<Vec<u8>, $crate::wire::WireError> {
            let mut out = Vec::new();
            try_encode_into(message, &mut out)?;
            Ok(out)
        }

        /// Reads one message starting at `pos` and moves `pos` past it.
        ///
        /// Delegated variants with a cursor hook (`via module { decode_from: decode_from_fn }` or
        /// 4-arg `delegates(..., decode_from_fn)`) advance `pos` by only the exact bytes consumed.
        /// Legacy slice delegates without a cursor hook consume the entire remainder of `bytes`.
        #[allow(dead_code)]
        pub(crate) fn decode_from(bytes: &[u8], pos: &mut usize) -> Option<$ty> {
            let start = *pos;
            let &tag = bytes.get(start)?;
            *pos = start + 1;
            match tag {
                $($tag => {
                    $(let $f = $crate::wire::Codec::take(&$codec, bytes, pos)?;)*
                    let allowed: bool = $crate::wire_table!(@eval_rule ($($rule)?));
                    allowed.then_some($ty::$v $($shape)?)
                })*
                $($ctags => {
                    $crate::wire_table!(
                        @decode_from_delegate $cpath, $mode, ($dec $default_dec_from),
                        tag, bytes, pos, start
                    )
                })*
                _ => None,
            }
        }

        /// Reads a message that must be all of `bytes`.
        pub(crate) fn decode(bytes: &[u8]) -> Option<$ty> {
            let &tag = bytes.first()?;
            #[allow(clippy::match_single_binding)]
            match tag {
                $($ctags => {
                    $crate::wire_table!(@decode_whole $cpath, $mode, $dec, tag, bytes)
                })*
                _ => {
                    let mut pos = 0usize;
                    let message = decode_from(bytes, &mut pos)?;
                    (pos == bytes.len()).then_some(message)
                }
            }
        }

        /// Tag and name of every table message, in table order.
        #[allow(dead_code)]
        pub(crate) const TAGS: &[(u8, &str)] = &[$(($tag, stringify!($v))),*];

        /// One generated value of every table message, for tests and pinned vectors.
        #[allow(dead_code)]
        pub(crate) fn samples(mode: $crate::wire::SampleMode) -> Vec<$ty> {
            let mut all = Vec::new();
            $({
                #[allow(unused_mut, unused_variables)]
                let mut s = $crate::wire::Sampler::new(u64::from($tag as u8), mode);
                // A line with a rule is sampled again until the rule holds.
                #[allow(clippy::never_loop)]
                all.push(loop {
                    $(let $f = $crate::wire::Codec::sample(&$codec, &mut s);)*
                    let allowed: bool = $crate::wire_table!(@eval_rule ($($rule)?));
                    if allowed {
                        break $ty::$v $($shape)?;
                    }
                });
            })*
            all
        }
    };
}
