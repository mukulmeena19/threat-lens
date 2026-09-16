# Dataset preparation

Dataset adapters should map CIC-IDS2017, CSE-CIC-IDS2018, UNSW-NB15, or a local flow
export into the canonical v1.0 numeric feature names plus one label column. Preserve
the raw source and adapter version in metadata. Normalize column spelling and missing
values in the adapter, not in the shared schema. Remove identifiers, addresses,
timestamps, labels, and split indicators from model inputs. Report class distribution,
duplicate rows, missingness, and the exact train/validation/test split seed. Never mix
flows from the same capture across train and test when that would leak capture-specific
patterns.
