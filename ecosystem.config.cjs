module.exports = {
  apps: [{
    name: 'ssh-telegram-monitor',
    script: './src/index.js',
    ...(process.env.SSH_MONITOR_NODE?{interpreter:process.env.SSH_MONITOR_NODE}:{}),
    cwd: __dirname,
    instances: 1,
    exec_mode: 'fork',
    autorestart: true,
    restart_delay: 5000,
    kill_timeout: 5000,
    time: true
  },{
    name:'ssh-telegram-updater',script:'./src/auto-update-pm2.js',cwd:__dirname,
    ...(process.env.SSH_MONITOR_NODE?{interpreter:process.env.SSH_MONITOR_NODE}:{}),instances:1,exec_mode:'fork',autorestart:true,time:true
  }]
};
