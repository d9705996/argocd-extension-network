const path = require('path');

// Argo CD loads every /tmp/extensions/**/extension*.js file into the UI and
// provides React as a global, so React must not be bundled.
module.exports = {
  entry: './src/index.tsx',
  output: {
    path: path.resolve(__dirname, 'dist/resources/calico'),
    filename: 'extension-calico.js',
    clean: true,
  },
  externals: {
    react: 'React',
  },
  resolve: {
    extensions: ['.ts', '.tsx', '.js'],
  },
  module: {
    rules: [{ test: /\.tsx?$/, loader: 'ts-loader', exclude: /node_modules/ }],
  },
  devtool: false,
  performance: { hints: false },
};
