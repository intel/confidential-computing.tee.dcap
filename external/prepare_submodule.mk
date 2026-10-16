#
# Copyright(c) 2011-2026 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause
#

# Idempotent fetch->patch->stamp for one patched external submodule: fetch at the pinned
# gitlink, patch in place once, stamp so re-runs are no-ops; an edited patch or bumped rev
# re-applies safely. Set the PREP_* inputs, then include; this defines the parse-time gates
# CHECK_SOURCE / NEED_PATCH and the prepare_code / check_stale / apply_patch targets, which the
# including Makefile wires into its own build (e.g. `all: check_stale $(CHECK_SOURCE) $(NEED_PATCH) <build>`).
#
# One patched submodule per include (cbor, openmp). For several in one Makefile, see
# "Multiple submodules" below.
#
# Required:
#   PREP_SRC            submodule dir (patch applied inside it as ../$(PREP_PATCH))
#   PREP_PATCH          patch file in this dir
#   PREP_PROBE          pristine file gating the fetch
# Optional:
#   PREP_STAMP          patch marker (default $(PREP_SRC)/.sgx_patched); must not be a file the
#                       patch itself creates, or the stamp-lost recovery path can never match
#   PREP_SUBMODULE_PATH repo-root path for messages (deduced from git otherwise)
#   PREP_CLONE_URL      standalone clone fallback outside a git work tree; without it a
#                       missing source hard-fails
#   PREP_CLONE_REF      branch/tag for that clone (optional)
#   PREP_PATCHED_PROBE  opt-in "<file>:<marker>" (split on the first ':'): a string the patch
#                       ADDS to a TRACKED file it MODIFIES, relative to $(PREP_SRC)
#   PREP_USE_LOCK       1 to flock the prep (default 1; set 0 to skip)
#   PREP_LOCK_FILE      lock path when PREP_USE_LOCK=1
#
# Also defined: ensure_patched = check_stale + fetch/patch only if the gates say so (silent
# no-op once stamped); the same thing a consumer's `all` lists by hand.
#
# Multiple submodules: set PREP_INSTANCES to a list of names and, per name <n>, the same
# inputs suffixed _<n> (PREP_SRC_<n>, PREP_PATCH_<n>, PREP_PROBE_<n>, optional ones likewise).
# Each instance runs this file as its own sub-make, so the single-instance logic below is
# reused unchanged. Defines <t>_<n> per instance and <t> for all of them, for
# t in ensure_patched / apply_patch / check_stale. Not defined in this mode: the parse-time
# gates CHECK_SOURCE / NEED_PATCH; list ensure_patched (or ensure_patched_<n>) as the
# prerequisite instead. Values are passed single-quoted, so they must not contain "'".

# Captured before anything else can append to MAKEFILE_LIST.
PREP_MK := $(abspath $(lastword $(MAKEFILE_LIST)))

# $(Q). Included directly: the per-instance sub-makes run this file without buildenv.mk.
include $(dir $(PREP_MK))../verbose.mk

# OFFLINE_BUILD=1 forbids network fetch; local patch steps still run.
OFFLINE_BUILD ?= 0
# PREPARATION_FORCE_PATCH=1: reset $(PREP_SRC) and re-apply (the only path that discards work).
PREPARATION_FORCE_PATCH ?= 0

ifneq ($(strip $(PREP_INSTANCES)),)

PREP_INSTANCE_VARS := SRC PATCH PROBE STAMP SUBMODULE_PATH CLONE_URL CLONE_REF PATCHED_PROBE USE_LOCK LOCK_FILE
PREP_INSTANCE_TARGETS := ensure_patched apply_patch check_stale

$(foreach n,$(PREP_INSTANCES),$(foreach v,SRC PATCH PROBE,$(if $(PREP_$(v)_$(n)),,\
	$(error PREP_INSTANCES: instance '$(n)' needs PREP_$(v)_$(n)))))

# PREP_INSTANCES= on the sub-make's command line selects the single-instance body there.
prep_instance_args = PREP_INSTANCES= OFFLINE_BUILD=$(OFFLINE_BUILD) PREPARATION_FORCE_PATCH=$(PREPARATION_FORCE_PATCH) \
	'PREP_RECOVERY_TARGET=apply_patch_$(1)' \
	$(foreach v,$(PREP_INSTANCE_VARS),$(if $(PREP_$(v)_$(1)),'PREP_$(v)=$(PREP_$(v)_$(1))'))

define prep_instance_rule
$(1)_$(2):
	+$$(Q)$$(MAKE) --no-print-directory -f $$(PREP_MK) $(1) $$(call prep_instance_args,$(2))
endef

# Keep the includer's default goal: the rules below would otherwise become it when included
# before the includer's first target.
prep_saved_goal := $(.DEFAULT_GOAL)
.PHONY: $(PREP_INSTANCE_TARGETS) $(foreach t,$(PREP_INSTANCE_TARGETS),$(addprefix $(t)_,$(PREP_INSTANCES)))
$(foreach t,$(PREP_INSTANCE_TARGETS),$(eval $(t): $(addprefix $(t)_,$(PREP_INSTANCES))))
$(foreach t,$(PREP_INSTANCE_TARGETS),$(foreach n,$(PREP_INSTANCES),$(eval $(call prep_instance_rule,$(t),$(n)))))
.DEFAULT_GOAL := $(prep_saved_goal)

else

PREP_STAMP ?= $(PREP_SRC)/.sgx_patched
PREP_USE_LOCK ?= 1
PREP_LOCK_FILE ?= $(abspath ./.sgx_prepare.lock)
PREP_RECOVERY_TARGET ?= apply_patch
# repo-root path to the submodule, for messages; deduced from the current git prefix if unset.
PREP_SUBMODULE_PATH ?= $(shell git rev-parse --show-prefix 2>/dev/null)$(PREP_SRC)

# Stamp id apply_patch writes: "<patch> <sha256> <rev>" (rev = submodule HEAD, else unknown);
# rebuilt here so the gate matches the writer exactly. Gated on $(PREP_SRC)/.git existing: `git -C
# <dir>` with no .git of its own walks UP to the nearest enclosing repo and happily returns ITS
# HEAD -- a real-looking but wrong rev, not "unknown" -- if $(PREP_SRC) sits inside one (e.g. a
# vendored/flattened source drop still nested in a git work tree).
STAMP_PATCH_ID := $(PREP_PATCH) $(shell sha256sum $(PREP_PATCH) 2>/dev/null | cut -d' ' -f1)
STAMP_REV := $(shell [ -e $(PREP_SRC)/.git ] && git -C $(PREP_SRC) rev-parse --verify -q HEAD 2>/dev/null || echo unknown)

# Opt-in spot check that the patch is still PRESENT, not merely once applied: the stamp is an
# untracked file, so `git checkout -f` / `submodule update -f` revert the tracked sources and
# leave it behind, still claiming a patched tree. One grep, no hashing; a marker the patch adds
# to a file it CREATES would not do -- those are untracked and survive the same revert. Unset =>
# no check. Not verification: a partial revert that spares the marker still passes.
# Split on the first ':'; the file path must contain no ':' or whitespace, the marker may.
PREP_PROBE_FILE = $(firstword $(subst :, ,$(PREP_PATCHED_PROBE)))
PREP_PROBE_MARK = $(patsubst $(PREP_PROBE_FILE):%,%,$(PREP_PATCHED_PROBE))
# Validate the SPLIT RESULT, not a word count: markers may contain spaces, so counting words
# accepts ":marker with spaces" and even "no colon at all", silently taking the file name from
# the marker text. An empty marker, or one that came back as the whole value (nothing split off),
# means it did not parse as <file>:<marker>.
ifneq ($(PREP_PATCHED_PROBE),)
  ifeq ($(PREP_PROBE_MARK),)
    $(error $(PREP_SRC): PREP_PATCHED_PROBE needs a non-empty marker after the first ':', got "$(PREP_PATCHED_PROBE)")
  endif
  ifeq ($(PREP_PROBE_MARK),$(PREP_PATCHED_PROBE))
    $(error $(PREP_SRC): PREP_PATCHED_PROBE must be "<file>:<marker>" with a non-empty file, got "$(PREP_PATCHED_PROBE)")
  endif
endif
# `--` so a marker starting with '-' stays an operand: grep would otherwise read it as options
# (e.g. "-DX" is consumed as --devices and reports absent even when present; "-x" is valid and
# leaves no file operand, so grep blocks on stdin).
PREP_MARKER_OK = [ -z "$(PREP_PATCHED_PROBE)" ] || grep -qF -- "$(PREP_PROBE_MARK)" "$(PREP_SRC)/$(PREP_PROBE_FILE)" 2>/dev/null

# A match needs the patch identity plus agreeing revs -- unless either side has no rev to
# compare. The submodule's git metadata (gitdir, core.worktree, ownership) does not survive
# every environment the source is built in, e.g. a container that bind-mounts the work tree
# elsewhere; a rev we merely cannot READ must not be mistaken for a rev that CHANGED, which
# would send an already-patched tree down the re-patch path. check_stale warns when it does.
# Split via `set --`, not `$${s% *}`/`$${s##* }`: GNU Make <4.3 mis-parses a "$${...}" shell
# brace-expansion nested inside a top-level $(shell ...) :=, miscounting it as an unterminated
# function call (reproduced under 4.2.1; fine in a recipe, only breaks at this parse-time use).
STAMP_CURRENT := $(shell set -f; set -- $$(cat $(PREP_STAMP) 2>/dev/null); rev=$$3; [ "$$1 $$2" = "$(STAMP_PATCH_ID)" ] && { [ "$$rev" = "$(STAMP_REV)" ] || [ "$$rev" = unknown ] || [ "$(STAMP_REV)" = unknown ]; } && { $(PREP_MARKER_OK); } && echo 1)

# Gates: fetch if source absent; patch if unstamped, stale, or forced. Both empty on rebuild.
CHECK_SOURCE :=
NEED_PATCH :=
ifeq ("$(wildcard $(PREP_PROBE))", "")
	CHECK_SOURCE := prepare_code
	NEED_PATCH := apply_patch
else ifneq ($(STAMP_CURRENT),1)
	NEED_PATCH := apply_patch
endif
ifeq ($(PREPARATION_FORCE_PATCH),1)
	NEED_PATCH := apply_patch
endif

# flock serializes prep across parallel make processes patching the same tree (default on;
# set PREP_USE_LOCK=0 to skip). Missing flock: warn, continue. Off => shell no-op (`:`).
ifeq ($(PREP_USE_LOCK),1)
PREP_LOCK_PREAMBLE = \
	lock_file="$(PREP_LOCK_FILE)"; \
	if command -v flock >/dev/null 2>&1; then \
		exec 9>"$$lock_file"; flock 9; \
	else \
		echo "WARNING: 'flock' not found; continuing without a preparation lock for $(PREP_SRC) (OK for single-threaded 'make preparation'; install util-linux for parallel-safe builds)."; \
	fi
else
PREP_LOCK_PREAMBLE = :
endif

# OFFLINE_BUILD=1 guard for the only networked step (prepare_code's fetch).
PREP_OFFLINE_GUARD = \
	if [ "$(OFFLINE_BUILD)" = "1" ]; then \
		echo "ERROR: OFFLINE_BUILD=1 but $(PREP_SUBMODULE_PATH) is missing, and fetching it needs network access."; \
		echo "       Provide the $(PREP_SRC) source out-of-band (the patch step then runs offline),"; \
		echo "       or run the top-level 'make preparation' with OFFLINE_BUILD=0 to fetch it automatically."; \
		exit 1; \
	fi

# The stamp is bookkeeping, not correctness: an unwritable one costs only the no-op fast path
# (an unstamped tree is re-verified against the patch by git itself), so warn, never fail. Bare
# `> $$stamp` would otherwise leave just the shell's "cannot create" on stderr, after a line
# claiming the stamp was written, on every build.
PREP_WRITE_STAMP = \
	echo "$$patch_id" > $$stamp || { \
		echo "WARNING: could not write $$stamp, so $(PREP_SRC) is re-checked against"; \
		echo "         $(PREP_PATCH) on every build instead of being skipped. Build is unaffected."; \
	}

.PHONY: prepare_code check_stale apply_patch ensure_patched

# Fetch when absent: initialize the submodule in a git work tree, else clone PREP_CLONE_URL if
# set, else hard-fail. A present source missing its probe is never discarded implicitly; only
# an initialized submodule can be explicitly reset. Drift of a present tree is left to check_stale.
prepare_code:
	$(Q)$(PREP_OFFLINE_GUARD); \
	$(PREP_LOCK_PREAMBLE); \
	if [ -f $(PREP_PROBE) ]; then \
		echo "$(PREP_SRC) already present (a parallel build fetched it); skipping fetch."; exit 0; \
	fi; \
	src_exists=0; \
	if [ -e "$(PREP_SRC)" ] || [ -L "$(PREP_SRC)" ]; then src_exists=1; fi; \
	if [ $$src_exists -eq 1 ] && [ "$(PREPARATION_FORCE_PATCH)" != "1" ]; then \
		empty_dir=0; \
		if [ -d "$(PREP_SRC)" ] && [ ! -L "$(PREP_SRC)" ]; then \
			if first_entry="$$(find "$(PREP_SRC)" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null)"; then \
				[ -z "$$first_entry" ] && empty_dir=1; \
			fi; \
		fi; \
		if [ $$empty_dir -ne 1 ]; then \
			echo "ERROR: $(PREP_PROBE) is missing, but $(PREP_SRC) already exists and is not"; \
			echo "       a readable empty directory. Refusing to replace a possibly edited source"; \
			src_top="$$([ -e "$(PREP_SRC)/.git" ] && git -C "$(PREP_SRC)" rev-parse --show-toplevel 2>/dev/null)"; \
			if git rev-parse --is-inside-work-tree >/dev/null 2>&1 && \
			   [ -n "$$src_top" ] && [ "$$src_top" = "$$(cd "$(PREP_SRC)" 2>/dev/null && pwd -P)" ]; then \
				echo "       tree. Restore the missing file, move the tree aside, or reset just this"; \
				echo "       source with 'make -C $(CURDIR) $(PREP_RECOVERY_TARGET) PREPARATION_FORCE_PATCH=1'."; \
			else \
				echo "       tree, and git cannot reset it here (not an initialized submodule)."; \
				echo "       Move it aside and re-run."; \
			fi; \
			exit 1; \
		fi; \
	fi; \
	if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then \
		force_arg=; [ "$(PREPARATION_FORCE_PATCH)" = "1" ] && force_arg=-f; \
		git submodule update $$force_arg --init --recursive -- $(PREP_SRC); \
	elif [ -n "$(PREP_CLONE_URL)" ]; then \
		git clone --depth 1 $(if $(PREP_CLONE_REF),-b $(PREP_CLONE_REF)) $(PREP_CLONE_URL) $(PREP_SRC); \
	else \
		echo "ERROR: $(PREP_SUBMODULE_PATH) is missing, not in a git work tree, and no PREP_CLONE_URL is set to fetch it."; \
		exit 1; \
	fi

# Warn (non-fatal) when the checkout is off the pinned gitlink ('+' in submodule status), or
# when the stamp's revision comparison is degraded. EITHER side can be missing: the rev
# readable NOW, or the one RECORDED when the stamp was written. The recorded one is the easy
# one to overlook -- a stamp written with no rev keeps passing once git becomes readable
# again, so it is never rewritten with a real one and the degraded compare latches silently.
check_stale:
	$(Q)if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then \
		case "$$(git submodule status -- $(PREP_SRC) 2>/dev/null)" in \
			'+'*) echo "WARNING: $(PREP_SRC) is not at the pinned commit (superproject gitlink); run 'git submodule update --init -- $(PREP_SUBMODULE_PATH)' to sync, or commit the new pin." ;; \
		esac; \
	fi; \
	if [ -f $(PREP_STAMP) ]; then \
		stamped_rev="$$(cat $(PREP_STAMP) 2>/dev/null)"; stamped_rev="$${stamped_rev##* }"; \
		why=; \
		if [ "$(STAMP_REV)" = unknown ]; then why="no usable git metadata for $(PREP_SRC) here"; fi; \
		if [ "$$stamped_rev" = unknown ]; then why="$${why:+$$why, and }the stamp itself recorded no revision"; fi; \
		if [ -n "$$why" ]; then \
			echo "WARNING: $(PREP_STAMP) cannot be validated against a source revision, so a"; \
			echo "         bumped submodule pin may not be re-patched ($$why)."; \
			[ -n "$(PREP_PATCHED_PROBE)" ] || echo "         No PREP_PATCHED_PROBE is set either, so nothing confirms the patch is still present."; \
		fi; \
	fi

# Apply in place, safe by default (never discards work unless PREPARATION_FORCE_PATCH=1):
#   force=1                -> reset (tracked + untracked), apply, stamp; refuses up front
#                             unless $(PREP_SRC) is a work-tree root of its own
#   stamp matches          -> already patched; skip
#   patch reverses cleanly -> already applied, stamp lost; rewrite stamp
#   patch applies cleanly  -> apply, stamp
#   otherwise              -> refuse (local changes, stale patch, or git answering about an
#                             enclosing repo, where it skips every path and still exits 0)
apply_patch: $(CHECK_SOURCE)
	$(Q)$(PREP_LOCK_PREAMBLE); \
	patch_hash="$$(sha256sum $(PREP_PATCH) | cut -d' ' -f1)"; \
	src_rev="$$([ -e $(PREP_SRC)/.git ] && git -C $(PREP_SRC) rev-parse --verify -q HEAD 2>/dev/null || echo unknown)"; \
	patch_id="$(PREP_PATCH) $$patch_hash $$src_rev"; \
	stamp="$(PREP_STAMP)"; \
	if [ "$(PREPARATION_FORCE_PATCH)" = "1" ]; then \
		echo "PREPARATION_FORCE_PATCH=1: resetting $(PREP_SRC) and re-applying $(PREP_PATCH)."; \
		src_top="$$([ -e $(PREP_SRC)/.git ] && git -C $(PREP_SRC) rev-parse --show-toplevel 2>/dev/null)"; \
		if [ -z "$$src_top" ] || [ "$$src_top" != "$$(cd $(PREP_SRC) 2>/dev/null && pwd -P)" ]; then \
			echo "ERROR: $(PREP_SRC) is not a git work tree of its own here, so 'reset --hard' and"; \
			echo "       'clean -fdq' would reset and DELETE files through an ENCLOSING repository"; \
			echo "       instead. Refusing before touching anything. Restore $(PREP_SRC)'s git"; \
			echo "       metadata (e.g. 'git submodule update --init -- $(PREP_SUBMODULE_PATH)')"; \
			echo "       and re-run."; \
			exit 1; \
		fi; \
		git -C $(PREP_SRC) reset --hard HEAD && git -C $(PREP_SRC) clean -fdq -- . || exit 1; \
		out="$$(LC_ALL=C git -C $(PREP_SRC) apply -v ../$(PREP_PATCH) 2>&1)"; rc=$$?; \
		echo "$$out"; \
		case "$$out" in *"Skipped patch"*) rc=1 ;; esac; \
		if [ $$rc -ne 0 ]; then \
			echo "ERROR: PREPARATION_FORCE_PATCH=1 reset $(PREP_SRC), but $(PREP_PATCH) did not apply"; \
			echo "       cleanly afterward (possibly git resolving $(PREP_SRC) to an enclosing"; \
			echo "       repository). Not stamping -- the tree is reset but unpatched."; \
			exit 1; \
		fi; \
		$(PREP_WRITE_STAMP); exit 0; \
	fi; \
	stamped="$$(cat $$stamp 2>/dev/null)"; \
	if [ "$${stamped% *}" = "$(PREP_PATCH) $$patch_hash" ] && \
	   { [ "$${stamped##* }" = "$$src_rev" ] || [ "$${stamped##* }" = unknown ] || [ "$$src_rev" = unknown ]; } && \
	   { $(PREP_MARKER_OK); }; then \
		echo "$(PREP_SRC) already patched ($$stamped); skipping."; \
		[ -n "$(PREP_PATCHED_PROBE)" ] || \
			echo "WARNING: no PREP_PATCHED_PROBE set for $(PREP_SRC), so nothing checked that $(PREP_PATCH) is still PRESENT -- a reverted tree keeps its stamp and would build unpatched."; \
		exit 0; \
	fi; \
	out="$$(LC_ALL=C git -C $(PREP_SRC) apply -v -R --check ../$(PREP_PATCH) 2>&1)"; rc=$$?; \
	case "$$out" in *"Skipped patch"*) rc=1 ;; esac; \
	if [ $$rc -eq 0 ]; then \
		$(PREP_MARKER_OK) || \
			echo "WARNING: $(PREP_SRC) does carry $(PREP_PATCH), but PREP_PATCHED_PROBE ($(PREP_PATCHED_PROBE)) no longer matches -- the marker is stale; update it in this submodule's Makefile, or the check is dead weight."; \
		echo "$(PREP_SRC) already carries $(PREP_PATCH); refreshing stamp ($$patch_id)."; \
		$(PREP_WRITE_STAMP); exit 0; \
	fi; \
	out="$$(LC_ALL=C git -C $(PREP_SRC) apply -v --check ../$(PREP_PATCH) 2>&1)"; rc=$$?; \
	case "$$out" in *"Skipped patch"*) rc=1 ;; esac; \
	if [ $$rc -eq 0 ]; then \
		git -C $(PREP_SRC) apply ../$(PREP_PATCH) || exit 1; \
		$(PREP_WRITE_STAMP); exit 0; \
	fi; \
	echo "ERROR: $(PREP_SRC) will not take $(PREP_PATCH) cleanly (local changes, a stale/"; \
	echo "       edited patch, or git resolving $(PREP_SRC) to an enclosing repository, where"; \
	echo "       it silently skips every path). Refusing to discard anything. Commit or stash"; \
	echo "       your changes in $(PREP_SUBMODULE_PATH), or re-run with"; \
	echo "       PREPARATION_FORCE_PATCH=1 to reset $(PREP_SRC) and re-apply the patch."; \
	$(PREP_MARKER_OK) || \
		echo "       (NOTE: PREP_PATCHED_PROBE ($(PREP_PATCHED_PROBE)) does not match either. If the patch IS applied here, the marker is stale.)"; \
	exit 1

# Last, so it never becomes the default goal of an includer that does not pin one.
ensure_patched: check_stale $(CHECK_SOURCE) $(NEED_PATCH)

endif
