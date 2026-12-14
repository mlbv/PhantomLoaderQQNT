<!-- SPDX-FileCopyrightText: 2026 movblock -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Plugin API selection

PhantomLoaderQQNT 1.2.1 provides the LiteLoader 5.2.1 API together with the extended PhantomLoader API. Each plugin selects its facade through the optional `api` field in manifest v4; when the field is absent, the loader selects LiteLoader so existing manifests continue to use their established surface.

~~~json
{
    "api": "PhantomLoader"
}
~~~

After evaluating a plugin's entry module, the loader calls its synchronous `onLoad(api)` initializer before registering lifecycle hooks. Main, preload and renderer entries may each export their own initializer, and the supplied object remains available through ordinary variables and closures.

~~~js
// Main or preload entry
let loader;

exports.onLoad = (api) => {
    loader = api;
};

// Renderer entry
export function onLoad(api) {
    loader = api;
}
~~~

LiteLoader plugins receive paths, the plugin registry, LiteLoader and QQ package metadata, runtime versions, configuration and plugin-management operations, together with `openExternal` and `openPath`. The LiteLoader global exposes the same legacy surface. A plugin selecting PhantomLoader receives those shared state and legacy operations alongside PhantomLoader package and version metadata, and its main-process facade additionally exposes `api.intercept` and `api.native`.

| Property | Value |
| --- | --- |
| PhantomLoader.versions.phantomloader | "1.2.1" |
| PhantomLoader.package.phantomloader.version | "1.2.1" |
| LiteLoader.versions.liteloader | "5.2.1" |
| LiteLoader.package.liteloader.version | "5.2.1" |

Here, PhantomLoader names the object passed to an opted-in plugin's initializer. Its main-process native binding is `phantomloader_native`, with `liteloader_native` retained as an alias, while preload and renderer initializers receive serializable metadata together with configuration, plugin-management and shell-bridge operations.

## Declared native addons

Manifest v4 may carry `native_addons`, an array of relative path prefixes inside the plugin directory. The loader validates and registers them with the native payload before the plugin's main `onLoad`, while core startup installs the process-wide filters. Modules whose full path starts with a declared prefix are omitted from in-process `K32EnumProcessModules` results and from ToolHelp module snapshots, the wrapper's module-trust predicate skips them, and the resident launcher process is omitted from ToolHelp process snapshots. The addon still loads normally through Node and its behavior is unchanged.

Declarations are a visibility control, not a security boundary. Undeclared native addons load normally and remain visible, absolute or escaping paths are rejected, and the filters do not cover Crashpad minidumps or server-supplied DLVM programs. Core startup arms the filters whether or not a plugin declares an addon.

```json
{
    "api": "PhantomLoader",
    "native_addons": ["node_modules/example-addon"]
}
```

`PHANTOMLOADERQQNT_PROFILE` takes precedence over `LITELOADERQQNT_PROFILE`; both variables select a profile containing plugin and data directories. Core configuration uses `data/LiteLoader/config.json` for either reserved loader slug, and plugin registration, dependency resolution, existing lifecycle exports and manifest v4 retain their established contracts.

The `local://` resource scheme and legacy settings CSS classes remain available, while settings navigation and content carry the `phantomloader` class. The preload bridge uses the respective `PhantomLoader.PhantomLoader.PhantomLoader` and `LiteLoader.LiteLoader.LiteLoader` channels.
