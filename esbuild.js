const esbuild = require('esbuild');

const isProduction = process.argv.includes('--production');
const isWatch = process.argv.includes('--watch');

async function main() {
  const extensionCtx = await esbuild.context({
    entryPoints: ['src/extension.ts'],
    bundle: true,
    format: 'cjs',
    minify: isProduction,
    sourcemap: !isProduction,
    sourcesContent: false,
    platform: 'node',
    outfile: 'dist/extension.js',
    external: ['vscode'],
    logLevel: 'info',
  });

  const hookRunnerCtx = await esbuild.context({
    entryPoints: ['src/git/hookRunner.ts'],
    bundle: true,
    format: 'cjs',
    minify: isProduction,
    sourcemap: false,
    sourcesContent: false,
    platform: 'node',
    outfile: 'dist/hookRunner.js',
    logLevel: 'info',
  });

  const regexWorkerCtx = await esbuild.context({
    entryPoints: ['src/policy/regexWorkerEntry.ts'],
    bundle: true,
    format: 'cjs',
    minify: isProduction,
    sourcemap: false,
    sourcesContent: false,
    platform: 'node',
    outfile: 'dist/regexWorker.js',
    logLevel: 'info',
  });

  const agentBridgeCtx = await esbuild.context({
    entryPoints: ['src/agent/bridgeCli.ts'],
    bundle: true,
    format: 'cjs',
    minify: isProduction,
    sourcemap: false,
    sourcesContent: false,
    platform: 'node',
    outfile: 'dist/agentBridge.js',
    logLevel: 'info',
  });

  if (isWatch) {
    await extensionCtx.watch();
    await hookRunnerCtx.watch();
    await regexWorkerCtx.watch();
    await agentBridgeCtx.watch();
    console.log('Watching for changes...');
  } else {
    await extensionCtx.rebuild();
    await hookRunnerCtx.rebuild();
    await regexWorkerCtx.rebuild();
    await agentBridgeCtx.rebuild();
    await extensionCtx.dispose();
    await hookRunnerCtx.dispose();
    await regexWorkerCtx.dispose();
    await agentBridgeCtx.dispose();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
