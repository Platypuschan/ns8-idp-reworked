import { TaskService, UtilService } from "@nethserver/ns8-ui-lib";
import { mapState } from "vuex";

// Keep the production NS8 host/task bridge; never expose task payload errors.
export default {
  mixins: [TaskService, UtilService],
  computed: { ...mapState(["instanceName", "core"]) },
  created() {
    this.mfaTasks = new Set();
  },
  beforeDestroy() {
    this.cancelMfaTasks();
  },
  methods: {
    cancelMfaTasks() {
      for (const cancel of this.mfaTasks) cancel();
    },
    mfaTask(action, data) {
      return new Promise((resolve, reject) => {
        const eventId = this.getUuid();
        const root = this.core.$root;
        let settled = false;
        let timer;
        const handlers = {};
        const finish = (error, output) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          Object.keys(handlers).forEach((name) =>
            root.$off(name, handlers[name])
          );
          this.mfaTasks.delete(cancel);
          if (error) reject(new Error("mfa_task_failed"));
          else resolve(output);
        };
        const cancel = () => finish(true);
        this.mfaTasks.add(cancel);
        handlers[`${action}-completed-${eventId}`] = (context, result) =>
          finish(!result || !result.output, result && result.output);
        handlers[`${action}-aborted-${eventId}`] = cancel;
        handlers[`${action}-validation-failed-${eventId}`] = cancel;
        Object.keys(handlers).forEach((name) => root.$on(name, handlers[name]));
        timer = setTimeout(cancel, 120000);
        Promise.resolve()
          .then(() =>
            this.createModuleTaskForApp(this.instanceName, {
              action,
              data,
              extra: {
                title: this.$t("mfa.title"),
                isNotificationHidden: true,
                eventId,
              },
            })
          )
          .catch(cancel);
      });
    },
  },
};
