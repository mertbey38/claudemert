#!/usr/bin/env python3
"""
jsrecon_scan.py — JSRecon Semgrep Scanner
==========================================
Kurulum:
    pip install semgrep

Kullanım:
    python3 jsrecon_scan.py /path/to/corpus
    python3 jsrecon_scan.py /path/to/corpus --output results --jobs 8

Corpus yapısı (JSRecon çıktısı gibi, framework_classifier gerekmez):
    corpus/
        account.idm.telekom.com/
            main.js
            chunk.js
        t-mobile.com/
            bundle.js
            vendor.js

Çıktı → results/ klasörü:
    findings_raw.json          Semgrep ham çıktısı
    missed.json                JSRecon'un kaçırdığı pattern'ler
    false_positives.json       JSRecon'un FP ürettiği yerler
    by_domain.json             Domain bazlı özet
    jsrecon_patterns.json      JSRecon'un MEVCUT pattern'leri (FP analizi için)
    summary.json               Genel istatistik
    README.md                  Claude Code için analiz promptu

GitHub'a push ettikten sonra Claude Code'a de ki:
    "README.md dosyasını oku, analiz et ve analyzer.go için Go kodu yaz"
"""

import os, sys, json, subprocess, argparse, time, math
from pathlib import Path
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor, as_completed

# ===========================================================================══
# JSRECON MEVCUT PATTERN'LER
# analyzer.go'dan çıkarılan tüm regex pattern'ler
# False positive analizi için kullanılır
# ===========================================================================══

JSRECON_PATTERNS = {

    # ── LAYER 1: LEXICAL ──────────────────────────────────────────────────────
    "layer1_base64": {
        "layer": 1, "desc": "Base64 decode",
        "regex": r"[A-Za-z0-9+/=]{20,}",
        "notes": "FP riski: normal base64 string'ler (resim, font data)",
    },
    "layer1_fromcharcode": {
        "layer": 1, "desc": "String.fromCharCode decode",
        "regex": r"String\.fromCharCode\(([0-9,\s]+)\)",
        "notes": "Obfuscated URL'leri açar",
    },
    "layer1_unicode_escape": {
        "layer": 1, "desc": "Unicode escape \\uXXXX",
        "regex": r"\\u([0-9a-fA-F]{4})",
        "notes": "FP riski: i18n string'leri",
    },
    "layer1_comment_url": {
        "layer": 1, "desc": "Kod yorumlarındaki URL'ler",
        "regex": r"(?://|/\*)\s*(https?://[^\s*]+|/api/[^\s*]+)",
        "notes": "FP riski: örnek URL'ler, TODOs",
    },

    # ── LAYER 1.5: PLATFORM CONFIG ────────────────────────────────────────────
    "platform_config_schema": {
        "layer": "1.5", "desc": "Platform config: schema/hostName/basePath/resources",
        "regex": r'"schema"\s*:\s*"(https?)"',
        "client_type": "platform-config",
        "notes": "Syncup-admin tarzı nested config'ler",
    },
    "platform_basepath_full": {
        "layer": "1.5", "desc": "basePath tam URL",
        "regex": r'"basePath"\s*:\s*"(https?://[^"]+)"',
        "client_type": "base-url-definition",
    },
    "platform_resources": {
        "layer": "1.5", "desc": "resources/endpoints/routes objesi",
        "regex": r'"(?:resources|endpoints|routes|apis|paths|services)"\s*:\s*\{',
        "client_type": "resource-config",
    },

    # ── LAYER 1.6: API DEFINITION OBJECTS ─────────────────────────────────────
    "api_def_methodtype": {
        "layer": "1.6", "desc": "methodType: o.POST tarzı SAP/özel",
        "regex": r"methodType\s*:\s*\w+\s*\.\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)",
        "client_type": "api-definition",
    },
    "api_def_requestbody": {
        "layer": "1.6", "desc": "requestBody objesi",
        "regex": r"requestBody\s*:\s*\{",
        "client_type": "api-definition",
        "notes": "OpenAPI tarzı tanımlar",
    },
    "api_def_curl": {
        "layer": "1.6", "desc": "curlRequest string",
        "regex": r"curlRequest\s*:\s*[\"'`]([^\"'`]+)[\"'`]",
        "client_type": "curl-command",
    },
    "api_def_route_path_method": {
        "layer": "1.6", "desc": "Route definition {path, method}",
        "regex": r"\{\s*(?:path|url|endpoint|route)\s*:\s*[\"']([^\"']+)[\"']\s*,\s*(?:method|httpMethod)\s*:\s*[\"'](GET|POST|PUT|PATCH|DELETE)[\"']",
        "client_type": "route-definition",
    },

    # ── LAYER 2: FETCH ────────────────────────────────────────────────────────
    "fetch_template": {
        "layer": 2, "desc": "fetch(`${var}/path`)",
        "regex": r"fetch\s*\(\s*`\$\{\w+\}(/[^`]+)`\s*(?:,\s*(\{[^}]*(?:\{[^}]*\}[^}]*)*\}))?\s*\)",
        "client_type": "fetch",
        "has_body": True,
        "notes": "FP riski: template literal içindeki her path",
    },
    "fetch_string": {
        "layer": 2, "desc": "fetch('string_url')",
        "regex": r"fetch\s*\(\s*[\"'`]\s*([^\"'`\s]{3,})\s*[\"'`]",
        "client_type": "fetch",
        "has_body": True,
        "notes": "FP riski: static asset URL'leri, CDN URL'leri",
    },
    "fetch_with_options": {
        "layer": 2, "desc": "fetch(url, {method, body, headers})",
        "regex": r"fetch\s*\(\s*[\"'`]([^\"'`]+)[\"'`]\s*,\s*(\{[^}]*(?:\{[^}]*\}[^}]*)*\})\s*\)",
        "client_type": "fetch-method-body",
        "has_body": True,
    },

    # ── LAYER 2: AXIOS ────────────────────────────────────────────────────────
    "axios_methods": {
        "layer": 2, "desc": "axios.get/post/put/patch/delete(url)",
        "regex": r"axios\s*\.\s*(get|post|put|patch|delete)\s*\(\s*[\"'`]([^\"'`]+)[\"'`](?:\s*,\s*(\{[^)]*\}))?",
        "client_type": "axios",
        "has_body": True,
    },
    "axios_config": {
        "layer": 2, "desc": "axios({method, url, data})",
        "regex": r"axios\s*\(\s*\{([^}]*(?:\{[^}]*\}[^}]*)*)\}\s*\)",
        "client_type": "axios-config",
        "has_body": True,
    },
    "axios_create": {
        "layer": 2, "desc": "axios.create({baseURL})",
        "regex": r"(\w+)\s*=\s*axios\s*\.\s*create\s*\(\s*\{([^}]*)\}\s*\)",
        "client_type": "axios-instance",
    },
    "axios_instance_methods": {
        "layer": 2, "desc": "instance.get/post/... (axios instance)",
        "regex": r"INSTANCE\s*\.\s*(get|post|put|patch|delete)\s*\(\s*[\"'`]([^\"'`]+)[\"'`]",
        "client_type": "axios",
        "notes": "INSTANCE = axios.create() sonucu değişken",
    },

    # ── LAYER 2: XHR ─────────────────────────────────────────────────────────
    "xhr_open": {
        "layer": 2, "desc": "xhr.open('METHOD', url)",
        "regex": r"\.open\s*\(\s*[\"'](\w+)[\"']\s*,\s*[\"'`]([^\"'`]+)[\"'`]",
        "client_type": "xhr",
        "has_body": True,
    },
    "xhr_send_body": {
        "layer": 2, "desc": "xhr.send({...}) veya JSON.stringify",
        "regex": r"\.send\s*\(\s*(?:JSON\.stringify\s*\()?\s*(\{[^}]+\})",
        "client_type": "xhr-send-body",
        "has_body": True,
    },
    "xhr_form_encoded": {
        "layer": 2, "desc": "xhr URLSearchParams body",
        "regex": r"new\s+URLSearchParams\s*\(",
        "client_type": "xhr-form-encoded",
        "has_body": True,
    },

    # ── LAYER 2: JQUERY ───────────────────────────────────────────────────────
    "jquery_ajax": {
        "layer": 2, "desc": "$.ajax({url, type/method, data})",
        "regex": r"\$\s*\.\s*ajax\s*\(\s*\{([^}]*(?:\{[^}]*\}[^}]*)*)\}\s*\)",
        "client_type": "jquery-ajax",
        "has_body": True,
        "notes": "FP riski: type:'GET' olan ajax çağrıları body olmayabilir",
    },
    "jquery_post_get": {
        "layer": 2, "desc": "$.post(url, data) / $.get(url) / $.getJSON(url)",
        "regex": r"\$\s*\.\s*(post|get|getJSON)\s*\(\s*[\"'`]([^\"'`]+)[\"'`]",
        "client_type": "jquery",
        "has_body": True,
    },
    "jquery_ajax_type": {
        "layer": 2, "desc": "$.ajax type:POST/PUT",
        "regex": r"type\s*:\s*[\"'](POST|PUT|PATCH|DELETE)[\"']\s*,\s*(?:\w+\s*:\s*[^,]+,\s*)*url\s*:\s*[\"']([^\"']+)[\"']",
        "client_type": "jquery-type-url",
        "has_body": True,
    },

    # ── LAYER 2: ANGULAR ──────────────────────────────────────────────────────
    "angular_httpclient": {
        "layer": 2, "desc": "this.http.get/post/put/patch/delete(url)",
        "regex": r"(?:this|self)\s*\.\s*(?:http|httpClient)\s*\.\s*(get|post|put|patch|delete|head|options)(?:<[^>]*)?\s*\(\s*[\"'`]([^\"'`]+)[\"'`](?:\s*,\s*(\{[^)]*\}))?",
        "client_type": "angular-http",
        "has_body": True,
        "framework": "Angular",
    },
    "angular_httpclient_request": {
        "layer": 2, "desc": "this.http.request('METHOD', url)",
        "regex": r"\.(?:httpClient|http)\s*\.\s*request\s*\(\s*[\"'](\w+)[\"']",
        "client_type": "angular-httpClient-request",
        "framework": "Angular",
    },
    "angular_httpclient_template": {
        "layer": 2, "desc": "this.http.post(`${base}/path`)",
        "regex": r"\.(?:httpClient|http)\s*\.\s*(post|put|patch)\s*\(`[^`]*`\s*,",
        "client_type": "httpClient-template-api",
        "framework": "Angular",
    },

    # ── LAYER 2: ANGULARJS ────────────────────────────────────────────────────
    "angularjs_http": {
        "layer": 2, "desc": "$http.get/post(url)",
        "regex": r"\$http\s*\.\s*(get|post|put|patch|delete)\s*\(\s*[\"'`]([^\"'`]+)[\"'`]",
        "client_type": "angularjs-http",
        "framework": "AngularJS",
    },
    "angularjs_http_config": {
        "layer": 2, "desc": "$http({method, url, data})",
        "regex": r"\$http\s*\(\s*\{([^}]*(?:\{[^}]*\}[^}]*)*)\}\s*\)",
        "client_type": "angularjs-http",
        "framework": "AngularJS",
    },
    "angularjs_resource": {
        "layer": 2, "desc": "$resource(url)",
        "regex": r"\$resource\s*\(\s*[\"'`]([^\"'`]+)[\"'`]",
        "client_type": "angularjs-resource",
        "framework": "AngularJS",
    },

    # ── LAYER 2: GRAPHQL ──────────────────────────────────────────────────────
    "graphql_operation": {
        "layer": 2, "desc": "GraphQL query/mutation/subscription string",
        "regex": r"(?:query|mutation|subscription)\s+(\w+)[^{]*\{([^}]*(?:\{[^}]*\}[^}]*)*)\}",
        "client_type": "graphql",
        "has_body": True,
        "notes": "FP riski: fragment tanımları, inline fragment'lar",
    },
    "graphql_gql_tag": {
        "layer": 2, "desc": "gql`` template tag",
        "regex": r"gql`([^`]+)`",
        "client_type": "graphql-tag",
        "has_body": True,
    },
    "graphql_variables": {
        "layer": 2, "desc": "GraphQL variables objesi",
        "regex": r"variables\s*:\s*(\{[^}]*\})",
        "client_type": "graphql-variables",
        "has_body": True,
    },

    # ── LAYER 2: WEBSOCKET ────────────────────────────────────────────────────
    "websocket_new": {
        "layer": 2, "desc": "new WebSocket(url)",
        "regex": r"new\s+WebSocket\s*\(\s*[\"'`]([^\"'`]+)[\"'`]",
        "client_type": "websocket",
    },
    "socketio": {
        "layer": 2, "desc": "io(url) / socket.emit(event, data)",
        "regex": r"io\s*\(\s*[\"'`]([^\"'`]+)[\"'`]",
        "client_type": "socket.io",
    },
    "socketio_emit": {
        "layer": 2, "desc": "socket.emit('event', {data})",
        "regex": r"socket\s*\.\s*emit\s*\(\s*[\"']([^\"']+)[\"']\s*,\s*(\{[^}]+\})",
        "client_type": "socket.io",
        "has_body": True,
    },
    "eventsource_sse": {
        "layer": 2, "desc": "new EventSource(url) SSE",
        "regex": r"new\s+EventSource\s*\(\s*[\"'`]([^\"'`]+)[\"'`]",
        "client_type": "eventsource",
    },

    # ── LAYER 2: REACT / VUE ──────────────────────────────────────────────────
    "swr_hook": {
        "layer": 2, "desc": "useSWR(url, fetcher)",
        "regex": r"useSWR\s*\(\s*[\"'`]([^\"'`]+)[\"'`]",
        "client_type": "swr",
        "framework": "React",
    },
    "tanstack_query": {
        "layer": 2, "desc": "useQuery/useInfiniteQuery/useMutation({queryFn: fetch(url)})",
        "regex": r"(?:useQuery|useInfiniteQuery|useMutation)\s*\(\s*(?:\{[^}]*queryFn\s*:\s*(?:\(\)\s*=>?)?\s*(?:fetch|axios\w*)\s*(?:\.\s*\w+\s*)?\(\s*[\"'`]([^\"'`]+)[\"'`])",
        "client_type": "tanstack-query",
        "framework": "React",
    },
    "vue_usefetch": {
        "layer": 2, "desc": "useFetch/useAsyncData/$fetch(url)",
        "regex": r"(?:useFetch|useAsyncData|\$fetch)\s*\(\s*[\"'`]([^\"'`]+)[\"'`]",
        "client_type": "vue-fetch",
        "framework": "Vue/Nuxt",
    },
    "vue_fetch_body": {
        "layer": 2, "desc": "$fetch(url, {method, body})",
        "regex": r"\$fetch\s*\(\s*[\"'`]([^\"'`]+)[\"'`]\s*,\s*\{[^}]*(?:body|data)\s*:",
        "client_type": "vue-fetch-body",
        "framework": "Vue/Nuxt",
        "has_body": True,
    },

    # ── LAYER 2: REDUX ────────────────────────────────────────────────────────
    "redux_thunk": {
        "layer": 2, "desc": "createAsyncThunk('name', async => fetch(url))",
        "regex": r"createAsyncThunk\s*\(\s*[\"'][^\"']+[\"']\s*,\s*async[^)]*\)\s*=>\s*\{[^}]*(?:fetch|axios)\s*(?:\.\s*\w+)?\s*\(\s*[\"'`]([^\"'`]+)[\"'`]",
        "client_type": "redux-thunk",
        "framework": "Redux",
        "has_body": True,
    },
    "rtk_query": {
        "layer": 2, "desc": "build.query/mutation({query: (arg) => url})",
        "regex": r"build(?:er)?\s*\.\s*(query|mutation)\s*\(",
        "client_type": "rtk-query",
        "framework": "Redux",
    },

    # ── LAYER 2: NEXT.JS ──────────────────────────────────────────────────────
    "nextjs_ssr": {
        "layer": 2, "desc": "getServerSideProps/getStaticProps fetch",
        "regex": r"(?:getServerSideProps|getStaticProps)\s*\(",
        "client_type": "next-ssr",
        "framework": "Next.js",
    },

    # ── LAYER 2: SUPERAGENT ───────────────────────────────────────────────────
    "superagent": {
        "layer": 2, "desc": "superagent/request.get/post(url)",
        "regex": r"(?:superagent|request)\s*\.\s*(get|post|put|patch|delete|head)\s*\(\s*[\"'`]([^\"'`]+)[\"'`]",
        "client_type": "superagent",
        "has_body": True,
    },

    # ── LAYER 2: BACKBONE ─────────────────────────────────────────────────────
    "backbone_url": {
        "layer": 2, "desc": "Backbone url property",
        "regex": r"url\s*:\s*(?:function\s*\(\)\s*\{\s*return\s*)?[\"'`]([^\"'`]+)[\"'`]",
        "client_type": "backbone",
        "framework": "Backbone",
        "notes": "FP riski: url property her yerde olabilir",
    },

    # ── LAYER 2: SPECIAL HTTP CLIENTS ─────────────────────────────────────────
    "send_beacon": {
        "layer": 2, "desc": "navigator.sendBeacon(url, data)",
        "regex": r"navigator\s*\.\s*sendBeacon\s*\(\s*[\"'`]([^\"'`]+)[\"'`]",
        "client_type": "send-beacon",
        "has_body": True,
    },
    "mtop_request": {
        "layer": 2, "desc": "Alibaba mtop.request()",
        "regex": r"mtop\s*\.\s*request\s*\(",
        "client_type": "mtop-request",
    },
    "windvane": {
        "layer": 2, "desc": "Alibaba WindVane.call()",
        "regex": r"WindVane\s*\.\s*call\s*\(",
        "client_type": "windvane-bridge",
    },

    # ── LAYER 2: BODY DETECTION ───────────────────────────────────────────────
    "json_stringify_body": {
        "layer": 2, "desc": "JSON.stringify({...}) body",
        "regex": r"JSON\.stringify\s*\(\s*\{",
        "client_type": "ds-json-stringify-body",
        "has_body": True,
        "notes": "FP riski: her JSON.stringify body değil",
    },
    "formdata_append": {
        "layer": 2, "desc": "formData.append('key', value)",
        "regex": r"\w+\s*\.\s*append\s*\(\s*[\"'][^\"']+[\"']",
        "client_type": "ds-formdata",
        "has_body": True,
    },
    "method_url_config": {
        "layer": 2, "desc": "method:'POST', url:'...' config",
        "regex": r"method\s*:\s*[\"'](POST|PUT|PATCH|DELETE|GET)[\"']",
        "client_type": "method-url-config",
        "has_body": True,
        "notes": "FP riski: method field her config object'te olabilir",
    },
    "inline_body_object": {
        "layer": 2, "desc": ".post(url, {field: value}) inline body",
        "regex": r"\.(post|put|patch)\s*\(\s*[\"'`]([^\"'`]{3,150})[\"'`]\s*,\s*(\{[^}]{1,500}\})",
        "client_type": "axios-with-body",
        "has_body": True,
    },
    "payload_var": {
        "layer": 2, "desc": "payload/requestPayload/postData variable",
        "regex": r"(?:payload|requestPayload|requestData|postData|postBody|bodyData|bodyParams)\s*:\s*(\{[^}]*(?:\{[^}]*\}[^}]*)*\})",
        "client_type": "var-body-proximity",
        "has_body": True,
    },

    # ── LAYER 2: MINIFIED / SPECIAL ───────────────────────────────────────────
    "minified_client": {
        "layer": 2, "desc": "Webpack minified: x.Ay.post(url)",
        "regex": r"\b(\w{1,3})\.Ay\.(get|post|put|patch|delete)\s*\(\s*[\"'`]([^\"'`]+)[\"'`]",
        "client_type": "minified-client",
        "notes": "FP riski: minified değişken isimleri çakışabilir",
    },
    "custom_client": {
        "layer": 2, "desc": "apiClient/httpClient/restClient.get/post(url)",
        "regex": r"(?:apiClient|httpClient|restClient|api|client|service)\s*\.\s*(get|post|put|patch|delete)\s*\(\s*[\"'`]([^\"'`]+)[\"'`]",
        "client_type": "custom-client",
        "notes": "FP riski: 'api', 'service', 'client' değişken isimleri çok yaygın",
    },
    "this_client": {
        "layer": 2, "desc": "this.client/api/http.get/post(url, body)",
        "regex": r"(?:this|self)\s*\.\s*(?:client|http|api|axios|request|service)\s*\.\s*(get|post|put|patch|delete)\s*\(\s*[\"'`]([^\"'`]+)[\"'`]\s*,\s*(\{[^}]{1,500}\})",
        "client_type": "this-client-body",
        "has_body": True,
    },
    "do_method_wrapper": {
        "layer": 2, "desc": "this.doPost/doGet/doRequest(url)",
        "regex": r"this\.(?:doPost|doGet|doPut|doPatch|doDelete|doRequest|doFetch)\s*\(\s*[\"'`]([^\"'`]{3,150})[\"'`]",
        "client_type": "do-method-wrapper",
    },

    # ── LAYER 2: SENTRY / STRIPE SPECIAL ──────────────────────────────────────
    "sentry_dsn": {
        "layer": 2, "desc": "Sentry DSN URL",
        "regex": r"dsn\s*[=:]\s*[\"'](https?://[a-f0-9]+@[^\"']+\.sentry\.io/[^\"']+)[\"']",
        "client_type": "sentry-dsn",
    },
    "stripe_api_url": {
        "layer": 2, "desc": "Stripe API hardcoded URL",
        "regex": r"[\"'](https://api\.stripe\.com/v[0-9]+/[a-zA-Z0-9/_\-]+)[\"']",
        "client_type": "stripe-api",
    },

    # ── LAYER 2: SAP ──────────────────────────────────────────────────────────
    "sap_enum_url": {
        "layer": 2, "desc": "SAP enum-based URL construction",
        "regex": r"(?:this|e|t)\s*\.\s*(?:get|post|put|patch|delete)\s*\(\s*\w+\s*\.\s*\w+",
        "client_type": "enum-httpClient-call",
        "framework": "SAP",
        "notes": "SAP'ın enum-tabanlı URL pattern'i",
    },

    # ── LAYER 3: AST ──────────────────────────────────────────────────────────
    "ast_fetch_confirmed": {
        "layer": 3, "desc": "AST: fetch() call node",
        "notes": "AST traversal ile doğrulanmış fetch çağrıları",
        "client_type": "fetch",
    },
    "ast_object_literal": {
        "layer": 3, "desc": "AST: {method, url} config object",
        "notes": "AST traversal ile config object'leri",
        "client_type": "config-object",
    },

    # ── LAYER 4: DATAFLOW ─────────────────────────────────────────────────────
    "dataflow_var_concat": {
        "layer": 4, "desc": "Variable + string concat: baseUrl + '/path'",
        "regex": r"(\w+)\s*\+\s*[\"'`]([^\"'`]+)[\"'`]",
        "client_type": "dataflow-concat",
        "notes": "FP riski: her string concat URL değil",
    },
    "dataflow_template": {
        "layer": 4, "desc": "Template literal: `${baseUrl}/path`",
        "regex": r"`[^`]*\$\{(\w+)\}([^`]*)`",
        "client_type": "dataflow-template",
        "notes": "FP riski: her template literal API değil",
    },
    "dataflow_url_var": {
        "layer": 4, "desc": "URL stored in variable",
        "regex": r"(?:const|let|var)\s+(\w+)\s*=\s*[\"'`]([^\"'`]+)[\"'`]",
        "client_type": "dataflow-var",
        "notes": "FP riski: her değişken URL değil",
    },
    "dataflow_fetch_var": {
        "layer": 4, "desc": "fetch(urlVariable) — variable used as URL",
        "regex": r"(?:fetch|axios\.?\w*)\s*\(\s*(\w+)\s*[,)]",
        "client_type": "dataflow-var",
        "notes": "FP riski: değişken tipi bilinmiyor",
    },

    # ── LAYER 5: SEMANTIC (FALSE POSITIVE FİLTRE) ─────────────────────────────
    "fp_filter_score_threshold": {
        "layer": 5, "desc": "Score < threshold → filtrelenir",
        "notes": "Score 10 altı atılır",
    },
    "fp_filter_garbage_url": {
        "layer": 5, "desc": "URL validation regex",
        "regex": r"^[a-zA-Z]\.[a-zA-Z]\.[A-Z]",
        "notes": "Minified değişken referansları atılır: a.b.C",
    },
    "fp_filter_short_url": {
        "layer": 5, "desc": "2 karakter URL → FP",
        "regex": r"^[a-zA-Z]{1,2}$",
        "notes": "Tek harf değişken isimleri atılır",
    },
    "fp_filter_sveltekit_prefix": {
        "layer": 5, "desc": "SvelteKit const _ = `${e}/api/v1` prefix detection",
        "regex": r"(?:const|let|var)\s+\w{1,3}\s*=\s*`\$\{\w{1,3}\}(/api(?:/v\d+)?)`",
        "notes": "Template literal prefix düzeltmesi — sadece path'lere uygulanır",
    },

    # ── FALSE POSITIVE BİLİNEN DURUMLAR ──────────────────────────────────────
    "known_fp_i18n": {
        "layer": "FP", "desc": "i18n translation key'leri API endpoint gibi görünür",
        "regex": r"/(en|de|tr|fr|es|it|nl|pl|ru|zh|ja|ko)/",
        "notes": "Locale path'leri endpoint değil — layer5'te -10 skor",
    },
    "known_fp_version_path": {
        "layer": "FP", "desc": "Versiyon string'leri: /1.0.0/ tarzı",
        "regex": r"/\d+\.\d+\.\d+/",
        "notes": "NPM/semver path'leri — layer5'te -15 skor",
    },
    "known_fp_hash_fingerprint": {
        "layer": "FP", "desc": "Hash/fingerprint: /abc123def456/ tarzı",
        "regex": r"[a-f0-9]{8,32}",
        "notes": "Cache-busting hash'ler — layer5'te -10 skor",
    },
    "known_fp_youtube": {
        "layer": "FP", "desc": "YouTube/video URL'leri JS içinde",
        "regex": r"youtube\.com/watch|youtu\.be/",
        "notes": "Statik video embed URL'leri",
    },
    "known_fp_cdn": {
        "layer": "FP", "desc": "CDN/static asset URL'leri",
        "regex": r"\.(woff|ttf|eot|svg#|png|jpg|css|ico)",
        "notes": "Font ve resim URL'leri",
    },
    "known_fp_get_with_login_path": {
        "layer": "FP", "desc": "GET /login, /register gibi → method hatalı",
        "notes": "layer5'te GET+semantic mismatch -8 skor",
    },
}

# ===========================================================================══
# SEMGREP KURALLARI (inline YAML — harici dosya gerekmez)
# Her kural mesajı pipe-separated:
#   KATEGORI|library|METHOD|url=...|body=...
# MISSED        = JSRecon kaçırıyor
# FALSE_POSITIVE = JSRecon yanlış positive üretiyor
# OBFUSCATED    = eval/atob gibi gizlenmiş
# ===========================================================================══

SEMGREP_RULES_YAML = r"""
rules:

# ===========================================================================
# KY
# ===========================================================================

  - id: jsrecon-ky-post
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|ky|POST|url=$URL|body=$BODY"
    pattern: "ky.post($URL, {json: $BODY, ...})"

  - id: jsrecon-ky-put
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|ky|PUT|url=$URL|body=$BODY"
    pattern: "ky.put($URL, {json: $BODY, ...})"

  - id: jsrecon-ky-patch
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|ky|PATCH|url=$URL|body=$BODY"
    pattern: "ky.patch($URL, {json: $BODY, ...})"

  - id: jsrecon-ky-get
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|ky|GET|url=$URL"
    pattern: ky.get($URL)

  - id: jsrecon-ky-delete
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|ky|DELETE|url=$URL"
    pattern: ky.delete($URL)

  - id: jsrecon-ky-instance
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|ky_instance|INSTANCE|url=$URL"
    pattern-either:
      - pattern: "ky.extend({prefixUrl: $URL, ...})"
      - pattern: "ky.create({prefixUrl: $URL, ...})"

# ===========================================================================
# WRETCH
# ===========================================================================

  - id: jsrecon-wretch-post
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|wretch|POST|url=$URL|body=$BODY"
    pattern: wretch($URL).post($BODY)

  - id: jsrecon-wretch-put
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|wretch|PUT|url=$URL|body=$BODY"
    pattern: wretch($URL).put($BODY)

  - id: jsrecon-wretch-patch
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|wretch|PATCH|url=$URL|body=$BODY"
    pattern: wretch($URL).patch($BODY)

  - id: jsrecon-wretch-get
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|wretch|GET|url=$URL"
    pattern: wretch($URL).get()

  - id: jsrecon-wretch-delete
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|wretch|DELETE|url=$URL"
    pattern: wretch($URL).delete()

# ===========================================================================
# GOT
# ===========================================================================

  - id: jsrecon-got-post
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|got|POST|url=$URL|body=$BODY"
    pattern: "got.post($URL, {json: $BODY, ...})"

  - id: jsrecon-got-put
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|got|PUT|url=$URL|body=$BODY"
    pattern: "got.put($URL, {json: $BODY, ...})"

  - id: jsrecon-got-patch
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|got|PATCH|url=$URL|body=$BODY"
    pattern: "got.patch($URL, {json: $BODY, ...})"

  - id: jsrecon-got-get
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|got|GET|url=$URL"
    pattern: got.get($URL)

  - id: jsrecon-got-delete
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|got|DELETE|url=$URL"
    pattern: got.delete($URL)

# ===========================================================================
# TRPC
# ===========================================================================

  - id: jsrecon-trpc-batch-link
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|trpc|POST|url=$URL"
    pattern-either:
      - pattern: "httpBatchLink({url: $URL, ...})"
      - pattern: "httpLink({url: $URL, ...})"

  - id: jsrecon-trpc-mutation-input
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|trpc_mutation|POST|body=$INPUT"
    pattern-either:
      - pattern: publicProcedure.input($INPUT).mutation(...)
      - pattern: protectedProcedure.input($INPUT).mutation(...)

  - id: jsrecon-trpc-query-input
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|trpc_query|GET|body=$INPUT"
    pattern-either:
      - pattern: publicProcedure.input($INPUT).query(...)
      - pattern: protectedProcedure.input($INPUT).query(...)

# ===========================================================================
# REMIX
# ===========================================================================

  - id: jsrecon-remix-action-json
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|remix_action|POST|body=$FIELDS"
    pattern: |
      export async function action({request}: $T) {
        const {$...FIELDS} = await request.json()
        ...
      }

  - id: jsrecon-remix-action-formdata
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|remix_form_action|POST|field=$FIELD"
    pattern: |
      export async function action({request}: $T) {
        ...
        const $FD = await request.formData()
        ...
        $FD.get($FIELD)
        ...
      }

  - id: jsrecon-remix-loader
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|remix_loader|GET|url=$URL"
    pattern: |
      export async function loader({request}: $T) {
        ...
        fetch($URL, ...)
        ...
      }

# ===========================================================================
# SVELTEKIT
# ===========================================================================

  - id: jsrecon-sveltekit-action
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|sveltekit_action|POST|field=$FIELD"
    pattern: |
      export const actions = {
        ...,
        $ACTION: async ({request}) => {
          ...
          $FD.get($FIELD)
          ...
        }
      }

  - id: jsrecon-sveltekit-load
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|sveltekit_load|GET|url=$URL"
    pattern: |
      export const load = async ({fetch}) => {
        ...
        fetch($URL, ...)
        ...
      }

# ===========================================================================
# NEXT.JS APP ROUTER (yeni - getServerSideProps degil)
# ===========================================================================

  - id: jsrecon-nextjs-app-post
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|nextjs_app_router|POST|body=$BODY"
    pattern: |
      export async function POST(request: Request) {
        const $BODY = await request.json()
        ...
      }

  - id: jsrecon-nextjs-app-get
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|nextjs_app_router|GET"
    pattern: |
      export async function GET(request: Request) {
        ...
      }

  - id: jsrecon-nextjs-server-action
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|nextjs_server_action|POST|body=$BODY"
    pattern: |
      "use server"
      ...
      async function $ACTION($BODY) {
        ...
      }

# ===========================================================================
# NUXT 3 SERVER ROUTES
# ===========================================================================

  - id: jsrecon-nuxt-event-handler
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|nuxt_handler|POST|body=$BODY"
    pattern-either:
      - pattern: |
          defineEventHandler(async (event) => {
            const $BODY = await readBody(event)
            ...
          })
      - pattern: |
          defineEventHandler(async (event) => {
            const {$...FIELDS} = await readBody(event)
            ...
          })

# ===========================================================================
# ZOD / YUP / JOI SCHEMA -> BODY
# ===========================================================================

  - id: jsrecon-zod-schema
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|zod_schema|POST|body=$SCHEMA"
    pattern: z.object($SCHEMA)

  - id: jsrecon-yup-schema
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|yup_schema|POST|body=$SHAPE"
    pattern: yup.object().shape($SHAPE)

  - id: jsrecon-joi-schema
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|joi_schema|POST|body=$SCHEMA"
    pattern: Joi.object($SCHEMA)

# ===========================================================================
# ADOBE AEM / GRANITE
# ===========================================================================

  - id: jsrecon-aem-granite-post
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|adobe_aem_granite|POST|url=$URL|body=$DATA"
    pattern-either:
      - pattern: "Granite.$.ajax({url: $URL, data: $DATA, ...})"
      - pattern: Granite.$.post($URL, $DATA)

  - id: jsrecon-aem-cq-http
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|adobe_aem_cq|POST|url=$URL"
    pattern-either:
      - pattern: CQ.HTTP.post($URL, $DATA, ...)
      - pattern: CQ.HTTP.get($URL, ...)

# ===========================================================================
# SAP ODATA
# ===========================================================================

  - id: jsrecon-sap-odata-create
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|sap_odata|POST|url=$PATH|body=$BODY"
    pattern: $MODEL.create($PATH, $BODY, ...)

  - id: jsrecon-sap-odata-update
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|sap_odata|PUT|url=$PATH|body=$BODY"
    pattern: $MODEL.update($PATH, $BODY, ...)

  - id: jsrecon-sap-odata-remove
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|sap_odata|DELETE|url=$PATH"
    pattern: $MODEL.remove($PATH, ...)

  - id: jsrecon-sap-odata-read
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|sap_odata|GET|url=$PATH"
    pattern: $MODEL.read($PATH, ...)

# ===========================================================================
# GRAPHQL ADVANCED (variables, client.request)
# ===========================================================================

  - id: jsrecon-gql-usemutation-vars
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|graphql_mutation_vars|POST|body=$VARS"
    pattern: |
      useMutation($QUERY, {
        variables: $VARS,
        ...
      })

  - id: jsrecon-gql-client-request
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|graphql_client_request|POST|body=$VARS"
    pattern: client.request($QUERY, $VARS)

  - id: jsrecon-gql-fetch-manual
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|graphql_fetch_manual|POST|url=$URL|body=$QUERY"
    pattern: |
      fetch($URL, {
        method: "POST",
        body: JSON.stringify({query: $QUERY, variables: $VARS}),
        ...
      })

# ===========================================================================
# TANSTACK QUERY / SWR ADVANCED
# ===========================================================================

  - id: jsrecon-tanstack-mutation-body
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|tanstack_mutation|POST|url=$URL|body=$BODY"
    pattern: |
      useMutation({
        mutationFn: ($BODY) => fetch($URL, {method: $M, body: JSON.stringify($BODY)}),
        ...
      })

  - id: jsrecon-swr-mutation
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|swr_mutation|POST|url=$URL"
    pattern: |
      useSWRMutation($URL, (url, {arg}) => fetch(url, {
        method: $M,
        body: JSON.stringify(arg),
        ...
      }))

# ===========================================================================
# FIREBASE / SUPABASE
# ===========================================================================

  - id: jsrecon-firebase-write
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|firebase|POST|url=$PATH|body=$DATA"
    pattern-either:
      - pattern: ref($DB, $PATH).set($DATA)
      - pattern: push(ref($DB, $PATH), $DATA)
      - pattern: update(ref($DB, $PATH), $DATA)

  - id: jsrecon-supabase-insert
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|supabase|POST|url=$TABLE|body=$DATA"
    pattern: supabase.from($TABLE).insert($DATA)

  - id: jsrecon-supabase-update
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|supabase|PUT|url=$TABLE|body=$DATA"
    pattern: supabase.from($TABLE).update($DATA)

  - id: jsrecon-supabase-rpc
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|supabase_rpc|POST|url=$FN|body=$PARAMS"
    pattern: supabase.rpc($FN, $PARAMS)

# ===========================================================================
# PINIA / VUEX ACTION
# ===========================================================================

  - id: jsrecon-pinia-action
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|pinia_action|POST|url=$URL|body=$PAYLOAD"
    pattern: |
      defineStore($ID, {
        ...,
        actions: {
          async $ACTION($PAYLOAD) {
            ...
            fetch($URL, ...)
            ...
          }
        }
      })

  - id: jsrecon-vuex-action
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|vuex_action|POST|url=$URL|body=$PAYLOAD"
    pattern: |
      async $ACTION({commit}, $PAYLOAD) {
        const {data} = await axios.$METHOD($URL, $PAYLOAD)
        ...
      }

# ===========================================================================
# WEBSOCKET BODY ADVANCED
# ===========================================================================

  - id: jsrecon-ws-send-json
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|websocket_send|WS|body=$BODY"
    pattern: $WS.send(JSON.stringify($BODY))

  - id: jsrecon-ws-send-typed
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|websocket_typed|WS|body=$PAYLOAD"
    pattern: |
      $WS.send(JSON.stringify({
        type: $TYPE,
        ...$PAYLOAD
      }))

# ===========================================================================
# FETCH ADVANCED
# ===========================================================================

  - id: jsrecon-fetch-urlencoded
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|fetch_urlencoded|POST|url=$URL|body=$PARAMS"
    pattern: |
      const $PARAMS = new URLSearchParams($DATA)
      ...
      fetch($URL, {
        method: "POST",
        body: $PARAMS,
        ...
      })

  - id: jsrecon-fetch-formdata
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|fetch_formdata|POST|url=$URL"
    pattern: |
      const $FD = new FormData()
      ...
      fetch($URL, {
        method: "POST",
        body: $FD,
      })

  - id: jsrecon-formdata-to-json
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|formdata_json|POST|url=$URL"
    pattern: |
      fetch($URL, {
        method: "POST",
        body: JSON.stringify(Object.fromEntries($FD.entries())),
        ...
      })

# ===========================================================================
# AXIOS INTERCEPTOR
# ===========================================================================

  - id: jsrecon-axios-interceptor
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|axios_interceptor|POST|body=$BODY"
    pattern: |
      axios.interceptors.request.use((config) => {
        config.data = $BODY
        ...
        return config
      })

# ===========================================================================
# HONO / ELYSIA / FASTIFY SERVER ROUTES
# ===========================================================================

  - id: jsrecon-hono-post
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|hono|POST|url=$PATH|body=$BODY"
    pattern: |
      app.post($PATH, async (c) => {
        const $BODY = await c.req.json()
        ...
      })

  - id: jsrecon-hono-get
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|hono|GET|url=$PATH"
    pattern: app.get($PATH, $HANDLER)

  - id: jsrecon-fastify-post
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|fastify|POST|url=$PATH"
    pattern: fastify.post($PATH, $HANDLER)

  - id: jsrecon-elysia-post
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|elysia|POST|url=$PATH"
    pattern: new Elysia().post($PATH, $HANDLER)

# ===========================================================================
# PUBSUB / T-MOBILE PHOENIX TARZI
# ===========================================================================

  - id: jsrecon-pubsub-service
    languages: [javascript, typescript]
    severity: INFO
    message: "MISSED|pubsub_service|$M|url=$BASE/$PATH"
    pattern: |
      {
        serviceName: $SVC,
        methods: [{
          method: $M,
          basePath: $BASE,
          servicePath: $PATH,
          ...
        }]
      }

# ===========================================================================
# EVAL / ATOB OBFUSCATED
# ===========================================================================

  - id: jsrecon-eval-obfuscated
    languages: [javascript, typescript]
    severity: WARNING
    message: "OBFUSCATED|eval|UNKNOWN|code=$CODE"
    pattern: eval($CODE)

  - id: jsrecon-atob-encoded
    languages: [javascript, typescript]
    severity: INFO
    message: "OBFUSCATED|atob|UNKNOWN|encoded=$B64"
    pattern: atob($B64)

  - id: jsrecon-function-constructor
    languages: [javascript, typescript]
    severity: WARNING
    message: "OBFUSCATED|function_constructor|UNKNOWN|code=$CODE"
    pattern: new Function($CODE)()

# ===========================================================================
# FALSE POSITIVE TESPITI
# Bunlar JSRecon'un yanlis urettigi endpoint'leri bulmak icin
# ===========================================================================

  - id: jsrecon-fp-i18n-path
    languages: [javascript, typescript]
    severity: INFO
    message: "FALSE_POSITIVE|i18n_path|GET|path=$PATH"
    patterns:
      - pattern-either:
          - pattern: $T($PATH)
          - pattern: t($PATH)
      - metavariable-regex:
          metavariable: $PATH
          regex: "^['\"]/(en|de|tr|fr|es|it|nl|pl|ru|zh|ja|ko)/"

  - id: jsrecon-fp-localhost-url
    languages: [javascript, typescript]
    severity: INFO
    message: "FALSE_POSITIVE|localhost_url|GET|url=$URL"
    patterns:
      - pattern: fetch($URL, ...)
      - metavariable-regex:
          metavariable: $URL
          regex: "^['\"]https?://localhost"

  - id: jsrecon-fp-image-path
    languages: [javascript, typescript]
    severity: INFO
    message: "FALSE_POSITIVE|image_asset|GET|path=$PATH"
    patterns:
      - pattern: const $VAR = $PATH
      - metavariable-regex:
          metavariable: $PATH
          regex: ".*\\.(png|jpg|jpeg|gif|svg|webp|ico|woff|ttf|eot)$"

  - id: jsrecon-fp-youtube-url
    languages: [javascript, typescript]
    severity: INFO
    message: "FALSE_POSITIVE|youtube_embed|GET|url=$URL"
    patterns:
      - pattern: const $VAR = $URL
      - metavariable-regex:
          metavariable: $URL
          regex: ".*youtube\\.com/.*"

  - id: jsrecon-fp-version-path
    languages: [javascript, typescript]
    severity: INFO
    message: "FALSE_POSITIVE|version_path|GET|path=$PATH"
    patterns:
      - pattern: const $VAR = $PATH
      - metavariable-regex:
          metavariable: $PATH
          regex: "^['\"]/(\\d+\\.)+\\d+/"

  - id: jsrecon-fp-get-login-path
    languages: [javascript, typescript]
    severity: INFO
    message: "FALSE_POSITIVE|get_on_auth_path|GET|url=$URL"
    patterns:
      - pattern: |
          fetch($URL, {method: "GET", ...})
      - metavariable-regex:
          metavariable: $URL
          regex: ".*(login|signin|signup|register|logout|auth|token|refresh|verify).*"

  - id: jsrecon-fp-generic-client-variable
    languages: [javascript, typescript]
    severity: INFO
    message: "FALSE_POSITIVE|generic_client_var|GET|url=$URL"
    patterns:
      - pattern-either:
          - pattern: api.get($URL)
          - pattern: client.get($URL)
      - metavariable-regex:
          metavariable: $URL
          regex: "^['\"][a-z_]{1,3}$"
"""


# ===========================================================================══
# ANA TARAMA
# ===========================================================================══

def run_scan(corpus_dir: str, output_dir: str, jobs: int = 8):
    corpus  = Path(corpus_dir).resolve()
    outdir  = Path(output_dir).resolve()
    outdir.mkdir(parents=True, exist_ok=True)

    print(f"\n{'='*60}")
    print(f"  JSRecon Semgrep Scanner")
    print(f"{'='*60}")
    print(f"  Corpus : {corpus}")
    print(f"  Output : {outdir}")
    print(f"  Jobs   : {jobs}")
    print(f"{'='*60}\n")

    # ── Domain listesi ────────────────────────────────────────────────────────
    print("  Domain'ler taranıyor...", end="", flush=True)
    domains = []
    for entry in sorted(os.scandir(corpus), key=lambda e: e.name):
        if not entry.is_dir() or entry.name.startswith("."):
            continue
        js_files = [
            f for _, _, files in os.walk(entry.path)
            for f in files
            if f.endswith(".js") and not f.endswith(".js.map")
        ]
        if js_files:
            domains.append({"name": entry.name, "path": entry.path, "js_count": len(js_files)})

    total_js = sum(d["js_count"] for d in domains)
    print(f" {len(domains)} domain, {total_js:,} JS dosyası")

    if not domains:
        print("  HATA: JS dosyası bulunan domain bulunamadı!")
        sys.exit(1)

    # ── Kural dosyasını yaz ───────────────────────────────────────────────────
    rules_path = outdir / "jsrecon_rules.yaml"
    rules_path.write_text(SEMGREP_RULES_YAML, encoding="utf-8")

    # ── Semgrep çalıştır ──────────────────────────────────────────────────────
    raw_path = outdir / "findings_raw.json"

    # ── Semgrep versiyon kontrolü ────────────────────────────────────────────
    try:
        ver = subprocess.run(["semgrep", "--version"], capture_output=True, encoding="utf-8", errors="replace")
        print(f"  Semgrep: {ver.stdout.strip()}")
    except FileNotFoundError:
        print("\n  HATA: semgrep bulunamadi -> pip install semgrep")
        sys.exit(1)

    # ── BATCH PARALEL TARAMA ─────────────────────────────────────────────────
    # 9000+ domain'i gruplara böl, her grubu paralel tara
    # BATCH_SIZE: kaç domain per semgrep process
    BATCH_SIZE = max(1, min(500, len(domains) // (jobs * 2)))
    domain_paths = [d["path"] for d in domains]

    # Grupla
    batches = []
    for i in range(0, len(domain_paths), BATCH_SIZE):
        batches.append(domain_paths[i:i+BATCH_SIZE])

    batch_dir = outdir / "batches"
    batch_dir.mkdir(exist_ok=True)

    print(f"\n  Batch tarama: {len(batches)} batch x ~{BATCH_SIZE} domain")
    print(f"  Paralel worker: {jobs}")

    # Her batch için argüman listesi
    # str() ile path'leri string'e çevir — subprocess encoding için kritik
    # corpus path'i de geç — relative path + cwd kullanarak WinError 206'yı önle
    batch_args = [
        (
            str(rules_path),
            [str(p) for p in batch],
            str(batch_dir / f"batch_{i:04d}.json"),
            max(1, jobs // min(jobs, len(batches))),
            10,
            str(corpus),
        )
        for i, batch in enumerate(batches)
    ]

    t0 = time.time()
    all_results = []
    done = 0
    errors_count = 0

    # ThreadPoolExecutor — subprocess spawn ettiği için thread yeterli
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=jobs) as exe:
        futures = {exe.submit(_run_semgrep_batch, a): i for i, a in enumerate(batch_args)}
        for fut in as_completed(futures):
            batch_idx = futures[fut]
            try:
                out_file, retcode, stderr = fut.result()
                done += 1

                if retcode == 2:
                    errors_count += 1
                    # exit=2 genelde kural parse hatası — stderr göster
                    if errors_count <= 3:
                        print(f"  [!] Batch {batch_idx} hata: {stderr[:150]}")
                elif os.path.exists(out_file):
                    try:
                        with open(out_file, encoding="utf-8") as f:
                            batch_data = json.load(f)
                        all_results.extend(batch_data.get("results", []))
                    except Exception:
                        pass

            except Exception as e:
                errors_count += 1

            # İlerleme
            if done % max(1, len(batches)//10) == 0 or done == len(batches):
                elapsed_so_far = time.time() - t0
                rate = done / elapsed_so_far if elapsed_so_far > 0 else 0
                eta  = (len(batches) - done) / rate if rate > 0 else 0
                print(f"  [{done:>4}/{len(batches)}]  "
                      f"{done/len(batches)*100:5.1f}%  "
                      f"{rate:.1f} batch/s  "
                      f"ETA:{eta:.0f}s  "
                      f"bulgular:{len(all_results):,}",
                      flush=True)

    elapsed = time.time() - t0

    # Birleşik sonuçları kaydet
    raw_path.write_text(
        json.dumps({"results": all_results}, ensure_ascii=False),
        encoding="utf-8"
    )

    print(f"\n  Bitti: {elapsed:.1f}s | {len(all_results):,} bulgu | {errors_count} batch hata")

    # Hata varsa semgrep kural syntax sorununu test et
    if errors_count > 0 and len(all_results) == 0:
        print("\n  Kural syntax testi yapılıyor...")
        env_val = os.environ.copy()
        env_val["PYTHONIOENCODING"] = "utf-8"
        env_val["PYTHONUTF8"] = "1"
        test = subprocess.run(
            ["semgrep", "--config", str(rules_path), "--validate"],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            env=env_val,
        )
        print(f"  Validate: {test.stdout[:300]}")
        print(f"  Stderr:   {test.stderr[:300]}")

    # ── Sonuçları işle ────────────────────────────────────────────────────────
    results = all_results
    print(f"\n  Toplam bulgu: {len(results):,}")

    missed, fp, obf = [], [], []
    by_domain  = defaultdict(list)
    by_rule    = defaultdict(list)

    for r in results:
        msg      = r["extra"]["message"]
        parts    = msg.split("|")
        cat      = parts[0] if parts else "UNKNOWN"
        domain   = _domain_from_path(r["path"], str(corpus))

        r["_domain"]   = domain
        r["_category"] = cat
        r["_parts"]    = parts

        by_domain[domain].append(r)
        by_rule[r["check_id"]].append(r)

        if cat == "MISSED":         missed.append(r)
        elif cat == "FALSE_POSITIVE": fp.append(r)
        elif cat == "OBFUSCATED":   obf.append(r)

    # ── Dosyaları yaz ─────────────────────────────────────────────────────────
    def fmt(lst):
        out = []
        for r in lst:
            p = r["_parts"]
            out.append({
                "rule":     r["check_id"],
                "domain":   r["_domain"],
                "file":     r["path"],
                "line":     r["start"]["line"],
                "category": p[0] if len(p)>0 else "",
                "library":  p[1] if len(p)>1 else "",
                "method":   p[2] if len(p)>2 else "",
                "details":  "|".join(p[3:]) if len(p)>3 else "",
                "code":     r["extra"].get("lines","")[:300],
            })
        return out

    with open(outdir/"missed.json","w", encoding="utf-8")          as f: json.dump(fmt(missed), f, indent=2)
    with open(outdir/"false_positives.json","w", encoding="utf-8") as f: json.dump(fmt(fp),     f, indent=2)
    with open(outdir/"obfuscated.json","w", encoding="utf-8")      as f: json.dump(fmt(obf),    f, indent=2)
    with open(outdir/"jsrecon_patterns.json","w", encoding="utf-8") as f: json.dump(JSRECON_PATTERNS, f, indent=2)

    # domain özeti
    dom_summary = {}
    for d, hits in by_domain.items():
        dom_summary[d] = {
            "total":          len(hits),
            "missed":         len([h for h in hits if h["_category"]=="MISSED"]),
            "false_positives":len([h for h in hits if h["_category"]=="FALSE_POSITIVE"]),
            "obfuscated":     len([h for h in hits if h["_category"]=="OBFUSCATED"]),
            "top_rules":      dict(sorted(
                {h["check_id"]: sum(1 for x in hits if x["check_id"]==h["check_id"]) for h in hits}.items(),
                key=lambda x:-x[1]
            )[:5]),
        }
    with open(outdir/"by_domain.json","w", encoding="utf-8") as f:
        json.dump(dom_summary, f, indent=2)

    # genel özet
    missed_rules = defaultdict(int)
    for m in missed: missed_rules[m["check_id"]] += 1
    fp_rules = defaultdict(int)
    for x in fp: fp_rules[x["check_id"]] += 1

    summary = {
        "corpus":           str(corpus),
        "scan_time_s":      round(elapsed,1),
        "total_domains":    len(domains),
        "total_js_files":   total_js,
        "total_findings":   len(results),
        "missed":           len(missed),
        "false_positives":  len(fp),
        "obfuscated":       len(obf),
        "top_missed_rules": dict(sorted(missed_rules.items(), key=lambda x:-x[1])[:20]),
        "top_fp_rules":     dict(sorted(fp_rules.items(),    key=lambda x:-x[1])[:10]),
    }
    with open(outdir/"summary.json","w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    # README
    (outdir/"README.md").write_text(_make_readme(summary, missed_rules, fp_rules), encoding="utf-8")

    # ── Ekrana özet ───────────────────────────────────────────────────────────
    print(f"\n{'='*60}")
    print(f"  TAMAMLANDI  ({elapsed:.1f}s)")
    print(f"{'='*60}")
    print(f"  Domain       : {len(domains):,}")
    print(f"  JS dosyası   : {total_js:,}")
    print(f"  Toplam bulgu : {len(results):,}")
    print(f"  MISSED       : {len(missed):,}   <- JSRecon kacirdi")
    print(f"  FALSE_POSITIVE: {len(fp):,}  <- JSRecon FP uretti")
    print(f"  OBFUSCATED   : {len(obf):,}")
    print(f"\n  Top missed:")
    for r,c in sorted(missed_rules.items(), key=lambda x:-x[1])[:8]:
        print(f"    {c:>5}x  {r}")
    print(f"\n  Çıktı: {outdir}/")
    print(f"\n  GitHub push:")
    print(f"    cd {outdir}")
    print(f"    git init && git add . && git commit -m 'scan'")
    print(f"    git push")
    print(f"\n  Claude Code'da:")
    print(f"    README.md dosyasını oku ve analiz et")
    print(f"{'='*60}\n")


def _domain_from_path(file_path: str, corpus_dir: str) -> str:
    try:
        return os.path.relpath(file_path, corpus_dir).split(os.sep)[0]
    except Exception:
        return "unknown"


def _make_readme(summary: dict, missed_rules: dict, fp_rules: dict) -> str:
    top_missed = sorted(missed_rules.items(), key=lambda x:-x[1])[:15]
    top_fp     = sorted(fp_rules.items(),    key=lambda x:-x[1])[:10]

    missed_table = "\n".join(f"| `{r}` | {c} |" for r,c in top_missed)
    fp_table     = "\n".join(f"| `{r}` | {c} |" for r,c in top_fp)

    return f"""# JSRecon Semgrep Tarama Sonuçları

## İstatistik
| | |
|---|---|
| Taranan domain | {summary['total_domains']:,} |
| Taranan JS | {summary['total_js_files']:,} |
| Toplam bulgu | {summary['total_findings']:,} |
| **MISSED** (JSRecon kaçırdı) | **{summary['missed']:,}** |
| **FALSE_POSITIVE** | **{summary['false_positives']:,}** |
| OBFUSCATED | {summary['obfuscated']:,} |
| Tarama süresi | {summary['scan_time_s']}s |

## Dosyalar
| Dosya | İçerik |
|---|---|
| `missed.json` | JSRecon'un kaçırdığı tüm pattern'ler |
| `false_positives.json` | JSRecon'un FP ürettiği durumlar |
| `obfuscated.json` | eval/atob ile gizlenmiş URL'ler |
| `jsrecon_patterns.json` | JSRecon'un mevcut 60+ pattern'i (regex, layer, notlar) |
| `by_domain.json` | Her domain için detay |
| `summary.json` | Bu özet |

## Claude Code Analiz Promptu

```
Şu dosyaları sırayla incele:

1. missed.json — JSRecon'un kaçırdığı pattern'ler
   Her unique "rule" için şunları yap:
   a) Bu pattern neden önemli? (hangi framework, güvenlik önemi)
   b) analyzer.go'nun hangi katmanına eklenmeli? (layer2Regex / layer1.6 / vb.)
   c) Go regex pattern'ini yaz (regexp.MustCompile ile)
   d) Body extraction kodu yaz (extractBodyFields veya inline)
   e) Endpoint struct'ı nasıl oluşturulmalı?
   f) Öncelik: HIGH (çok bulgu, kritik framework) / MEDIUM / LOW
   Öncelik sırasıyla listele, her biri için tam Go kodu ver.

2. false_positives.json — JSRecon'un FP'leri
   Her unique "rule" için:
   a) Neden FP üretiyor? (layer5Semantic'teki hangi açık?)
   b) layer5Semantic'e eklenecek filtre kodu yaz
   c) Score düşürme mü, hard filter mi? Go kodu ver.

3. jsrecon_patterns.json ile missed.json'u karşılaştır:
   - Tamamen eksik olanlar vs. var ama body extraction zayıf olanlar
   - İkinci grup için mevcut regex'i iyileştiren Go kodu yaz

4. by_domain.json — En fazla missed olan TOP 5 domain:
   - Bu domain'e özel pattern var mı?
   - Hangi framework?

Tüm Go kodlarını tek bir diff/patch formatında sun:
// === LAYER 2 EKLEMELERİ ===
// ...Go kodu...

// === LAYER 5 FİLTRELER ===
// ...Go kodu...
```

## Top Missed Pattern'ler
| Kural | Adet |
|---|---|
{missed_table}

## Top False Positive'ler
| Kural | Adet |
|---|---|
{fp_table}
"""


def _run_semgrep_batch(args):
    """
    Tek bir domain grubunu tara.
    Windows'ta komut satırı uzunluk limitini (32768 char) aşmamak için
    relative path + cwd kullanır.
    """
    rules_path, domains_subset, output_file, jobs, timeout, corpus_dir = args

    # Targets dosyasını batch klasörüne yaz (debug için)
    targets_file = output_file.replace(".json", "_targets.txt")
    try:
        with open(targets_file, "w", encoding="utf-8") as tf:
            for d in domains_subset:
                tf.write(d + "\n")
    except Exception as e:
        return output_file, 2, f"targets write error: {e}"

    try:
        # Absolute path'leri corpus_dir'e göre relative'e çevir
        # Böylece "C:\Users\...\javascript\domain.com" yerine sadece "domain.com" geçer
        # Bu Windows komut satırı limitini aşmayı önler
        rel_paths = []
        for d in domains_subset:
            try:
                rel = os.path.relpath(d, corpus_dir)
                rel_paths.append(rel)
            except ValueError:
                # Farklı drive'da ise absolute kullan
                rel_paths.append(d)

        cmd = [
            "semgrep",
            "--config", rules_path,
            "--json",
            "--output", os.path.abspath(output_file),
            "--jobs", str(jobs),
            "--timeout", str(timeout),
            "--max-memory", "800",
            "--no-git-ignore",
            "--include=*.js",
            "--exclude=*.min.js",
            "--exclude=node_modules",
            "--exclude=vendor",
            "--exclude=dist",
            "--quiet",
        ]
        # Relative path'leri argüman olarak ekle (çok daha kısa)
        for d in rel_paths:
            cmd.append(d)

        # Windows için: PYTHONIOENCODING ayarla
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUTF8"] = "1"

        proc = subprocess.run(
            cmd,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            cwd=corpus_dir,
        )
        return output_file, proc.returncode, proc.stderr[:300]
    except Exception as e:
        return output_file, 2, str(e)


def main():
    ap = argparse.ArgumentParser(description="JSRecon Semgrep Scanner")
    ap.add_argument("corpus",          help="Corpus klasörü (domain/js yapısı)")
    ap.add_argument("--output", "-o",  default="results", help="Çıktı klasörü")
    ap.add_argument("--jobs",   "-j",  type=int, default=8)
    args = ap.parse_args()

    if not os.path.exists(args.corpus):
        print(f"HATA: {args.corpus} bulunamadı"); sys.exit(1)

    run_scan(args.corpus, args.output, args.jobs)


if __name__ == "__main__":
    main()
