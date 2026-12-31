module.exports = {
  apps: [{
    name: 'ssh-telegram-monitor',
    script: './src/index.js',
    cwd: __dirname,
    instances: 1,
    exec_mode: 'fork',
    autorestart: true,
    restart_delay: 5000,
    kill_timeout: 5000,
    time: true
  }]
};
