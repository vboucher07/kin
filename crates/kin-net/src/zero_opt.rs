//! An `Option`-like slot whose `None` variant is guaranteed to be all-zero bytes.
//!
//! `Option<T>` puts its `None` discriminant into a niche inside `T` whenever one exists
//! (e.g. a non-zero byte in a `bool` or enum field). Even a single non-zero byte in a `static`
//! moves the entire static from `.bss` into `.data` (flash). `#[repr(u8)]` guarantees `None`
//! has discriminant `0` and padding payload bytes, so [`crate::node::NodeSlot`] always lands
//! in `.bss` regardless of the fields inside `Node`.

use core::fmt;

/// `Option<T>` with a guaranteed all-zero `None` representation.
#[repr(u8)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum ZeroOpt<T> {
    #[default]
    None = 0,
    Some(T) = 1,
}

#[allow(dead_code)]
impl<T> ZeroOpt<T> {
    pub(crate) const NONE: Self = ZeroOpt::None;

    #[inline]
    pub(crate) const fn is_some(&self) -> bool {
        matches!(self, ZeroOpt::Some(_))
    }

    #[inline]
    pub(crate) const fn is_none(&self) -> bool {
        matches!(self, ZeroOpt::None)
    }

    #[inline]
    #[allow(clippy::wrong_self_convention)]
    pub(crate) fn is_some_and(self, f: impl FnOnce(T) -> bool) -> bool {
        match self {
            ZeroOpt::Some(v) => f(v),
            ZeroOpt::None => false,
        }
    }

    #[inline]
    #[allow(clippy::wrong_self_convention)]
    pub(crate) fn is_none_or(self, f: impl FnOnce(T) -> bool) -> bool {
        match self {
            ZeroOpt::Some(v) => f(v),
            ZeroOpt::None => true,
        }
    }

    #[inline]
    pub(crate) fn map_or<U>(self, default: U, f: impl FnOnce(T) -> U) -> U {
        match self {
            ZeroOpt::Some(v) => f(v),
            ZeroOpt::None => default,
        }
    }

    #[inline]
    pub(crate) const fn as_ref(&self) -> Option<&T> {
        match self {
            ZeroOpt::Some(v) => Some(v),
            ZeroOpt::None => None,
        }
    }

    #[inline]
    pub(crate) const fn as_mut(&mut self) -> Option<&mut T> {
        match self {
            ZeroOpt::Some(v) => Some(v),
            ZeroOpt::None => None,
        }
    }

    #[inline]
    pub(crate) fn into_option(self) -> Option<T> {
        match self {
            ZeroOpt::Some(v) => Some(v),
            ZeroOpt::None => None,
        }
    }

    #[inline]
    pub(crate) fn from_option(opt: Option<T>) -> Self {
        match opt {
            Some(v) => ZeroOpt::Some(v),
            None => ZeroOpt::None,
        }
    }

    #[inline]
    pub(crate) fn take(&mut self) -> Option<T> {
        core::mem::replace(self, ZeroOpt::None).into_option()
    }

    #[inline]
    pub(crate) fn replace(&mut self, value: T) -> Option<T> {
        core::mem::replace(self, ZeroOpt::Some(value)).into_option()
    }

    #[inline]
    pub(crate) fn insert(&mut self, value: T) -> &mut T {
        *self = ZeroOpt::Some(value);
        match self {
            ZeroOpt::Some(v) => v,
            ZeroOpt::None => unreachable!(),
        }
    }

    #[inline]
    pub(crate) fn clear(&mut self) {
        *self = ZeroOpt::None;
    }

    #[inline]
    pub(crate) fn map<U>(self, f: impl FnOnce(T) -> U) -> Option<U> {
        self.into_option().map(f)
    }

    #[inline]
    pub(crate) fn filter(self, predicate: impl FnOnce(&T) -> bool) -> Option<T> {
        self.into_option().filter(predicate)
    }

    #[inline]
    pub(crate) fn unwrap_or(self, default: T) -> T {
        self.into_option().unwrap_or(default)
    }
}

impl<T> From<Option<T>> for ZeroOpt<T> {
    #[inline]
    fn from(opt: Option<T>) -> Self {
        ZeroOpt::from_option(opt)
    }
}

impl<T: fmt::Debug> fmt::Debug for ZeroOpt<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_ref().fmt(f)
    }
}

impl<T> IntoIterator for ZeroOpt<T> {
    type Item = T;
    type IntoIter = core::option::IntoIter<T>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.into_option().into_iter()
    }
}

impl<'a, T> IntoIterator for &'a ZeroOpt<T> {
    type Item = &'a T;
    type IntoIter = core::option::IntoIter<&'a T>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.as_ref().into_iter()
    }
}

impl<'a, T> IntoIterator for &'a mut ZeroOpt<T> {
    type Item = &'a mut T;
    type IntoIter = core::option::IntoIter<&'a mut T>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.as_mut().into_iter()
    }
}
