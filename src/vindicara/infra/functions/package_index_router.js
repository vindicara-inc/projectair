// Viewer-request router for packages.vindicara.io (CloudFront Functions, ES5.1).
//
// The index answers for the projects Vindicara publishes and hands every other
// project to the public index, so one flag installs AIR and its dependencies:
//   pip install projectair --index-url https://packages.vindicara.io/simple/
// Because our own names are always answered here, a same-named package on any
// other index can never be picked instead (no dependency confusion).
//
// OWN_PROJECTS is filled in by package_index_stack.py; keep names normalized.
var OWN_PROJECTS = __OWN_PROJECTS__;
var UPSTREAM = 'https://pypi.org/simple/';

function redirect(location) {
  return {
    statusCode: 302,
    statusDescription: 'Found',
    headers: { location: { value: location }, 'cache-control': { value: 'public, max-age=300' } }
  };
}

function normalize(name) {
  return name.toLowerCase().replace(/[-_.]+/g, '-');
}

function handler(event) {
  var request = event.request;
  var uri = request.uri;
  if (uri === '/simple') {
    return redirect('/simple/');
  }
  var match = uri.match(/^\/simple\/([^\/]+)\/?$/);
  if (match) {
    var name = normalize(match[1]);
    if (OWN_PROJECTS.indexOf(name) === -1) {
      return redirect(UPSTREAM + name + '/');
    }
    if (uri !== '/simple/' + name + '/') {
      return redirect('/simple/' + name + '/');
    }
  }
  if (uri.charAt(uri.length - 1) === '/') {
    request.uri = uri + 'index.html';
  }
  return request;
}
