<template>
  <cv-grid fullWidth>
    <cv-row
      ><cv-column class="page-title"
        ><h2>{{ $t("mfa.title") }}</h2></cv-column
      ></cv-row
    >
    <cv-row
      ><cv-column>
        <p>{{ $t("mfa.description") }}</p>
        <p v-if="message" role="alert">{{ message }}</p>
        <cv-select
          :label="$t('mfa.realm')"
          v-model="domain"
          :disabled="pending"
          @input="selectRealm"
        >
          <cv-select-option value="">{{
            $t("mfa.choose_realm")
          }}</cv-select-option>
          <cv-select-option
            v-for="realm in realms"
            :key="realm.name"
            :value="realm.name"
            >{{ realm.name }}</cv-select-option
          >
        </cv-select>
        <p v-if="!pending && !realms.length">{{ $t("mfa.no_realms") }}</p>
        <p v-if="domain && !policy">{{ $t("mfa.unknown") }}</p>
        <NsButton
          type="button"
          :disabled="pending"
          @click="domain ? selectRealm(domain) : listRealms()"
          >{{ $t("mfa.refresh") }}</NsButton
        >
        <cv-tile v-if="policy" light>
          <p>{{ $t("mfa.policy") }}: {{ policy.mode }}</p>
          <p>{{ $t("mfa.revision") }}: {{ policy.revision }}</p>
          <p>
            {{ $t("mfa.operational") }}:
            {{ $t(policy.operational ? "mfa.yes" : "mfa.no") }}
          </p>
          <ul>
            <li v-for="(issue, index) in policy.issues" :key="index">
              {{ issueText(issue) }}
            </li>
          </ul>
          <p>{{ $t("mfa.warning") }}</p>
          <cv-form @submit.prevent="savePolicy">
            <cv-select
              :label="$t('mfa.mode')"
              v-model="mode"
              :disabled="pending"
              @input="confirmed = false"
            >
              <cv-select-option value="off">{{
                $t("mfa.off")
              }}</cv-select-option>
              <cv-select-option value="password_totp">{{
                $t("mfa.password_totp")
              }}</cv-select-option>
            </cv-select>
            <label for="mfa-age">{{ $t("mfa.age") }}</label>
            <input
              id="mfa-age"
              class="bx--text-input"
              type="number"
              min="300"
              max="86400"
              step="1"
              v-model.number="maxAge"
              :disabled="pending"
              @input="confirmed = false"
            />
            <label
              ><input type="checkbox" v-model="confirmed" :disabled="pending" />
              {{ $t("mfa.confirm") }}</label
            >
            <NsButton data-test="save" type="submit" :disabled="!canSave">{{
              $t("mfa.save")
            }}</NsButton>
          </cv-form>
          <hr />
          <h3>{{ $t("mfa.users") }}</h3>
          <p>{{ $t("mfa.owner_notice") }}</p>
          <cv-form @submit.prevent="lookupUsers">
            <cv-text-input
              :label="$t('mfa.username')"
              v-model="username"
              :disabled="pending"
            />
            <NsButton type="submit" :disabled="pending || !username">{{
              $t("mfa.lookup")
            }}</NsButton>
          </cv-form>
          <p v-if="lookedUp && !users.length">{{ $t("mfa.no_users") }}</p>
          <ul>
            <li v-for="user in users" :key="user.user_id">
              <label
                ><input
                  type="radio"
                  name="mfa-user"
                  :value="user.user_id"
                  v-model="selectedUserId"
                  :disabled="pending"
                  @change="resetConfirmation = ''"
                />
                {{ user.username }} — {{ user.user_id }} — LDAP_ID:
                {{ user.ldap_id }}
              </label>
              <p>
                {{ $t("mfa.enrolled") }}:
                {{
                  $t(user.otp_configured ? "mfa.yes_value" : "mfa.no_value")
                }}; {{ $t("mfa.blocked") }}:
                {{ $t(user.blocked ? "mfa.yes_value" : "mfa.no_value") }}
              </p>
            </li>
          </ul>
          <template v-if="selectedUser">
            <p>{{ $t("mfa.reset_warning") }}</p>
            <cv-text-input
              :label="$t('mfa.reset_literal')"
              v-model="resetConfirmation"
              :disabled="pending"
            />
            <NsButton
              data-test="reset"
              kind="danger"
              type="button"
              :disabled="!canReset"
              @click="resetUser"
              >{{ $t("mfa.reset") }}</NsButton
            >
          </template>
        </cv-tile>
      </cv-column></cv-row
    >
  </cv-grid>
</template>
<script>
import MfaTasks from "../mixins/mfa-tasks.js";
import { QueryParamService, PageTitleService } from "@nethserver/ns8-ui-lib";
export default {
  name: "Mfa",
  mixins: [MfaTasks, QueryParamService, PageTitleService],
  pageTitle() {
    return this.$t("mfa.title");
  },
  beforeRouteEnter(to, from, next) {
    next((vm) => {
      vm.watchQueryData(vm);
      vm.urlCheckInterval = vm.initUrlBindingForApp(vm, "mfa");
    });
  },
  data() {
    return {
      q: { page: "mfa" },
      urlCheckInterval: null,
      domain: "",
      realms: [],
      mode: "off",
      policy: null,
      maxAge: 3600,
      confirmed: false,
      pending: true,
      message: "",
      generation: 0,
      username: "",
      users: [],
      lookedUp: false,
      selectedUserId: "",
      resetConfirmation: "",
    };
  },
  watch: {
    username() {
      this.clearUsers();
    },
    selectedUserId() {
      this.resetConfirmation = "";
    },
  },
  computed: {
    selectedUser() {
      return this.users.find((user) => user.user_id === this.selectedUserId);
    },
    canReset() {
      return (
        !this.pending &&
        this.policy &&
        this.selectedUser &&
        this.resetConfirmation === "reset-totp-and-revoke-sessions"
      );
    },
    canSave() {
      return (
        !this.pending &&
        this.policy &&
        this.confirmed &&
        ["off", "password_totp"].includes(this.mode) &&
        Number.isInteger(this.maxAge) &&
        this.maxAge >= 300 &&
        this.maxAge <= 86400
      );
    },
  },
  created() {
    this.listRealms();
  },
  beforeRouteLeave(to, from, next) {
    this.dispose();
    next();
  },
  beforeDestroy() {
    this.dispose();
  },
  methods: {
    async listRealms() {
      const generation = this.generation;
      try {
        const output = await this.mfaTask("list-realms", {});
        if (generation !== this.generation) return;
        if (!output || !Array.isArray(output.realms)) throw new Error();
        this.realms = output.realms;
      } catch (_) {
        if (generation === this.generation)
          this.message = this.$t("mfa.failed");
      } finally {
        if (generation === this.generation) this.pending = false;
      }
    },
    clearUsers() {
      this.users = [];
      this.lookedUp = false;
      this.selectedUserId = "";
      this.resetConfirmation = "";
    },
    async lookupUsers() {
      if (this.pending || !this.policy || !this.username) return;
      this.clearUsers();
      const generation = this.generation;
      const username = this.username;
      this.pending = true;
      this.message = "";
      try {
        const output = await this.mfaTask("get-mfa-users", {
          domain: this.domain,
          username,
        });
        if (generation !== this.generation || username !== this.username)
          return;
        if (
          !output ||
          !Array.isArray(output.users) ||
          output.users.some(
            (user) =>
              !user ||
              user.username !== username ||
              typeof user.user_id !== "string" ||
              !user.user_id ||
              typeof user.ldap_id !== "string" ||
              !user.ldap_id ||
              typeof user.otp_configured !== "boolean" ||
              typeof user.blocked !== "boolean"
          ) ||
          new Set(output.users.map((user) => user.user_id)).size !==
            output.users.length
        )
          throw new Error();
        this.users = output.users.map((user) => ({
          user_id: user.user_id,
          username: user.username,
          ldap_id: user.ldap_id,
          otp_configured: user.otp_configured,
          blocked: user.blocked,
        }));
        this.lookedUp = true;
      } catch (_) {
        if (generation === this.generation)
          this.message = this.$t("mfa.failed");
      } finally {
        if (generation === this.generation) this.pending = false;
      }
    },
    async resetUser() {
      if (!this.canReset) return;
      const generation = this.generation;
      const domain = this.domain;
      const data = {
        domain,
        user_id: this.selectedUser.user_id,
        expected_ldap_id: this.selectedUser.ldap_id,
        expected_revision: this.policy.revision,
        confirmation: "reset-totp-and-revoke-sessions",
      };
      this.pending = true;
      this.resetConfirmation = "";
      this.message = "";
      try {
        const output = await this.mfaTask("reset-user-mfa", data);
        if (generation !== this.generation) return;
        if (
          !output ||
          output.user_id !== data.user_id ||
          output.blocked !== false ||
          output.retryable !== false ||
          !Array.isArray(output.issues) ||
          output.issues.length !== 0 ||
          !Number.isInteger(output.revision) ||
          output.revision <= data.expected_revision
        )
          throw new Error();
        await this.selectRealm(domain);
        if (this.policy) this.message = this.$t("mfa.reset_completed");
      } catch (_) {
        if (generation === this.generation) {
          this.policy = null;
          this.clearUsers();
          this.message =
            this.$t("mfa.failed") + " " + this.$t("mfa.reset_incomplete");
        }
      } finally {
        if (generation === this.generation) this.pending = false;
      }
    },
    dispose() {
      clearInterval(this.urlCheckInterval);
      this.generation++;
      this.cancelMfaTasks();
      this.policy = null;
    },
    issueText(issue) {
      const known = [
        "not_operational",
        "unsupported_flow",
        "policy_off",
        "realm_disabled",
        "user_domain_not_found",
      ];
      return this.$t(
        known.includes(issue) ? "mfa.issue_" + issue : "mfa.issue_unknown"
      );
    },
    acceptPolicy(output) {
      if (
        !output ||
        output.domain !== this.domain ||
        !["off", "password_totp"].includes(output.mode) ||
        !Number.isInteger(output.revision) ||
        output.revision < 0 ||
        typeof output.operational !== "boolean" ||
        !Array.isArray(output.issues) ||
        !Number.isInteger(output.sso_max_age_seconds) ||
        output.sso_max_age_seconds < 300 ||
        output.sso_max_age_seconds > 86400
      )
        throw new Error();
      // Project only contract fields. No credentials or arbitrary backend details.
      this.policy = {
        mode: output.mode,
        revision: output.revision,
        operational: output.operational,
        issues: output.issues,
      };
      this.mode = output.mode;
      this.maxAge = output.sso_max_age_seconds;
      this.confirmed = false;
    },
    async selectRealm(domain) {
      this.generation++;
      this.cancelMfaTasks();
      this.clearUsers();
      this.domain = domain;
      this.policy = null;
      this.confirmed = false;
      this.mode = "off";
      this.maxAge = 3600;
      this.message = "";
      this.pending = false;
      if (!domain || !this.realms.some((realm) => realm.name === domain))
        return;
      const generation = this.generation;
      this.pending = true;
      try {
        const output = await this.mfaTask("get-mfa-policy", { domain });
        if (generation === this.generation) this.acceptPolicy(output);
      } catch (_) {
        if (generation === this.generation)
          this.message = this.$t("mfa.failed");
      } finally {
        if (generation === this.generation) this.pending = false;
      }
    },
    async savePolicy() {
      if (!this.canSave) return;
      const generation = this.generation;
      const data = {
        domain: this.domain,
        mode: this.mode,
        sso_max_age_seconds: this.maxAge,
        expected_revision: this.policy.revision,
        confirm: true,
      };
      this.clearUsers();
      this.pending = true;
      this.confirmed = false;
      this.message = "";
      try {
        const output = await this.mfaTask("alter-mfa-policy", data);
        if (generation === this.generation) this.acceptPolicy(output);
      } catch (_) {
        if (generation === this.generation) {
          this.policy = null;
          this.message = this.$t("mfa.failed");
        }
      } finally {
        if (generation === this.generation) this.pending = false;
      }
    },
  },
};
</script>
