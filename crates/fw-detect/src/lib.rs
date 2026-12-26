//! Detection: tier-0 patterns, tier-1 classifier plug-in, calibration.

pub mod calibration;
pub mod classifier;
pub mod detector;
pub mod hash;
pub mod normalize;
#[cfg(feature = "onnx")]
pub mod onnx;
pub mod packs;
pub mod patterns;
