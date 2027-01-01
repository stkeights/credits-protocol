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

//! Copy-on-write [`BTreeSet`] wrapper so [`crate::LedgerState`] clones share large sets until
//! the first mutation (`Arc::make_mut`). Used for spent nullifiers and finalized transaction ids
//! so seal-path atomic staging does not pay `O(|set|)` per operation.

use alloc::collections::BTreeSet;
use alloc::sync::Arc;
use core::ops::{Deref, DerefMut};

/// A [`BTreeSet`] that clones in `O(1)` by sharing an [`Arc`], and copies the set on the first
/// mutable borrow through [`DerefMut`].
#[derive(Debug)]
pub struct SharedSet<T> {
    inner: Arc<BTreeSet<T>>,
}

impl<T> Default for SharedSet<T> {
    fn default() -> Self {
        Self {
            inner: Arc::new(BTreeSet::new()),
        }
    }
}

impl<T> Clone for SharedSet<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T> SharedSet<T> {
    /// Empty shared set.
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    /// True when this handle is the only one holding the set (a subsequent mutation will not
    /// allocate a copy).
    #[inline]
    pub fn is_unique(&self) -> bool {
        Arc::strong_count(&self.inner) == 1
    }

    /// How many handles currently share this set.
    #[inline]
    pub fn share_count(&self) -> usize {
        Arc::strong_count(&self.inner)
    }
}

impl<T> Deref for SharedSet<T> {
    type Target = BTreeSet<T>;

    #[inline]
    fn deref(&self) -> &BTreeSet<T> {
        &self.inner
    }
}

impl<T: Clone + Ord> DerefMut for SharedSet<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut BTreeSet<T> {
        Arc::make_mut(&mut self.inner)
    }
}

impl<T: PartialEq> PartialEq for SharedSet<T> {
    fn eq(&self, other: &Self) -> bool {
        self.inner.as_ref() == other.inner.as_ref()
    }
}

impl<T: Eq> Eq for SharedSet<T> {}

impl<'a, T> IntoIterator for &'a SharedSet<T> {
    type Item = &'a T;
    type IntoIter = alloc::collections::btree_set::Iter<'a, T>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.inner.iter()
    }
}

impl<T> From<BTreeSet<T>> for SharedSet<T> {
    fn from(set: BTreeSet<T>) -> Self {
        Self {
            inner: Arc::new(set),
        }
    }
}

impl<T: Clone> From<&SharedSet<T>> for BTreeSet<T> {
    fn from(set: &SharedSet<T>) -> Self {
        set.inner.as_ref().clone()
    }
}

impl<T: Clone> From<SharedSet<T>> for BTreeSet<T> {
    fn from(set: SharedSet<T>) -> Self {
        match Arc::try_unwrap(set.inner) {
            Ok(owned) => owned,
            Err(shared) => shared.as_ref().clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_primitives::Hash32;

    #[test]
    fn clone_shares_until_mutation() {
        let mut a = SharedSet::new();
        for i in 0..64u8 {
            a.insert(Hash32::from_bytes([i; 32]));
        }
        let b = a.clone();
        assert_eq!(a.share_count(), 2);
        assert_eq!(a.len(), b.len());
        a.insert(Hash32::from_bytes([0xff; 32]));
        assert!(a.is_unique());
        assert_eq!(b.share_count(), 1);
        assert_eq!(a.len(), 65);
        assert_eq!(b.len(), 64);
        assert!(!b.contains(&Hash32::from_bytes([0xff; 32])));
    }
}
