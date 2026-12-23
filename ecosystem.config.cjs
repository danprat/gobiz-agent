module.exports = {
  apps: [
    {
      name: "gobiz-agent",
      script: "./index.mjs",
      cwd: __dirname,
      instances: 1,
      exec_mode: "fork",
      autorestart: true,
      watch: false,
      max_memory_restart: "150M",
      min_uptime: "10s",
      max_restarts: 15,
      restart_delay: 5000,
      kill_timeout: 6000,
      merge_logs: true,
      time: true,
      env: {
        NODE_ENV: "production",
      },
    },
  ],
};
