# IO River MCP Server

A remote MCP server for the [IO River](https://ioriver.io) multi-CDN platform,
built with Python, FastMCP, and FastAPI.

## Available Tools

### Services

| Tool                              | Description                                  |
| --------------------------------- | -------------------------------------------- |
| `list_services`                   | List all IO River services                   |
| `get_service`                     | Get details of a specific service            |
| `create_service`                  | Create a new service                         |
| `update_service`                  | Update an existing service                   |
| `delete_service`                  | Delete a service                             |
| `list_service_providers`          | List CDN providers attached to a service     |
| `add_service_provider`            | Attach a CDN provider to a service           |
| `remove_service_provider`         | Detach a CDN provider from a service         |
| `attach_certificate_to_service`   | Attach an SSL certificate to a service       |
| `remove_certificate_from_service` | Remove a certificate from a service          |
| `replace_certificate_in_service`  | Replace a certificate on a service           |

### Behaviors

Behaviors are stored in the service config. Write tools save to the service's pending **draft** (creating it if needed, reusing it if it exists); nothing is live until `deploy_draft` is called. Behavior IDs are UUIDs.

| Tool                  | Description                                                                          |
| --------------------- | ------------------------------------------------------------------------------------ |
| `get_behavior_schema` | JSON Schema of a behavior (`behavior`, `action`, `conditions` or `default_behavior`) |
| `list_behaviors`      | List the default and conditional behaviors (from the draft if one exists)            |
| `get_behavior`        | Get a behavior by UUID                                                               |
| `create_behavior`     | Add a conditional behavior (`name`, `condition`, `action`), optionally at a position |
| `update_behavior`     | Replace a behavior (or the default behavior's action) – saved to the draft           |
| `delete_behavior`     | Delete a conditional behavior – saved to the draft                                   |

The schema served by `get_behavior_schema` is generated from the IO River OpenAPI spec into `src/schemas/behaviors.json` (and `src/schemas/resources.json` for `get_service_config_schema`). Regenerate both when the related API changes:

```bash
pipenv run python scripts/sync_schema.py path/to/ioriver.yaml
```

### Domains, Origins, Origin Sets and Origin Probes

These are stored in the service config and work like behaviors: write tools save to the pending **draft** and nothing is live until `deploy_draft` is called. IDs are UUIDs, and `create_*` returns the new item with its UUID. `update_*` replaces the whole item while keeping its UUID. Every draft save is validated as a whole, so create referenced items first (origins and probes before origin sets, origin sets before domain mappings). `delete_*` is refused, with the referencing items listed, while a domain mapping, origin set or behavior still uses the item.

| Tool                                                                                   | Description                                                                      |
| -------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------- |
| `list_domains` / `get_domain` / `create_domain` / `update_domain` / `delete_domain`    | Domains with aliases and path-to-origin mappings                                 |
| `list_origins` / `get_origin` / `create_origin` / `update_origin` / `delete_origin`    | Origins (`custom_origin`, `s3_origin` or `msl_origin`)                           |
| `list_origin_sets` / `get_origin_set` / `create_origin_set` / `update_origin_set` / `delete_origin_set` | Failover groups of origins                                      |
| `list_origin_probes` / `get_origin_probe` / `create_origin_probe` / `update_origin_probe` / `delete_origin_probe` | Health probes used by origin sets                        |
| `get_service_config_schema`                                                            | JSON Schema of a `domain`, `origin`, `origin_set`, `origin_probe`, `waf_custom_rule`, `waf_rate_limit_rule`, `log_destination`, `edge_compute_function`, `protocol` or `geo_restriction` |

### WAF Rules

Custom rules (`waf.custom`) and rate-limit rules (`waf.rate_limit`) are stored in the service config and work like behaviors: write tools save to the pending **draft**, and nothing is live until `deploy_draft` is called. IDs are UUIDs and rule names are unique within each list. **Rule order matters**: `create_*` appends by default, or inserts at a 0-based `position`; `update_*` keeps the rule's position. List results include `waf_enabled`; the WAF settings themselves (enabling WAF, managed rules, Check Point, API protection) are not managed by these tools.

| Tool                                                                                                                         | Description                                               |
| ---------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------- |
| `list_waf_custom_rules` / `get_waf_custom_rule` / `create_waf_custom_rule` / `update_waf_custom_rule` / `delete_waf_custom_rule` | Custom rules (`name`, `condition`, `action`, `ignore_params`, ...) |
| `list_waf_rate_limit_rules` / `get_waf_rate_limit_rule` / `create_waf_rate_limit_rule` / `update_waf_rate_limit_rule` / `delete_waf_rate_limit_rule` | Rate-limit rules (`num_of_requests`, `time_window_seconds`, `block_duration_seconds`, ...) |

### Audit Logs

| Tool              | Description                                                         |
| ----------------- | ------------------------------------------------------------------- |
| `list_audit_logs` | Review the changes made in the account within a time window         |

`start` and `end` (Unix ms) are required. Each entry has `time`, `type`, `scope` (service name or `Account`), `actor` (user email or API token name), `action` (`created`, `updated`, `deleted` or `event`) and a field-level `changes` diff, capped at 50 changes per entry. Filter by `types`, `names` (who made the change) and `scopes`; the response lists the available values in `filter_options`. Results are paged, 10 per page, newest first. `include_raw=true` adds the full parsed `before`/`after`, which for service-config deployments is the entire configuration. Requires an admin or admin-viewer role.

### WAF Tuning

The WAF tuning service learns from blocked traffic and proposes patterns for you to classify as `legit` (a false positive) or `malicious`. Suggestions and decisions are the same records: a suggestion is pending until it is decided, and an undo returns it to pending. Suggestion IDs are numeric.

**Decisions are applied immediately** to the live WAF configuration on all of the service's CDN providers (they trigger a provider redeploy). They are not part of the service-config draft, so `deploy_draft` does not apply to them. Marking a pattern `legit` reduces protection, so the tools are meant to be used only on an explicit decision by the user.

| Tool                             | Description                                                                          |
| -------------------------------- | ------------------------------------------------------------------------------------ |
| `get_waf_learning_level`         | Learning level and recommendation for a service                                      |
| `list_waf_tuning_suggestions`    | Pending suggestions, most frequent first                                             |
| `decide_waf_tuning_suggestion`   | Decide a pending suggestion as `legit` or `malicious`                                |
| `list_waf_tuning_decisions`      | Suggestions that already have a decision                                             |
| `undo_waf_tuning_decision`       | Return a decided suggestion to pending                                               |

Decide and undo first check that the suggestion belongs to the service, and that it is pending (decide) or decided (undo). The tuning API only returns suggestions updated in the last 7 days, so older decisions stay in effect but are not listed and cannot be undone through the MCP.

### Service Config

| Tool                           | Description                                                              |
| ------------------------------ | ------------------------------------------------------------------------ |
| `get_service_config`           | Get the full live config, or the pending draft with `draft=true`         |
| `get_draft_status`             | Check for a pending draft and which config sections differ from live     |
| `deploy_draft`                 | Deploy the pending draft (all of its changes) and wait for completion    |
| `discard_draft`                | Discard the pending draft                                                |
| `list_service_config_versions` | List recent deployed config versions                                     |
| `list_url_signing_keys`        | URL signing keys (public keys only; read-only)                           |

`list_url_signing_keys` is a read-only view of a config section. Like the other reads it returns the pending draft if one exists (`is_draft: true`), otherwise the live config.

### Geo Restriction, Protocol, Log Destinations and Edge Compute

These sections of the service config are read-write. Write tools save to the pending **draft**, and nothing is live until `deploy_draft` is called.

| Tool                                                                                                                         | Description                                                                                          |
| ---------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| `list_geo_restrictions` / `set_geo_restriction` / `remove_geo_restriction`                                                   | The allow/deny country restriction (1-20 ISO codes); `set` replaces it                               |
| `list_protocol_configs` / `update_protocol_config`                                                                           | HTTP/2, HTTP/3, IPv6, WebSockets, viewer mTLS. **Partial update**: only the fields passed are changed |
| `list_log_destinations` / `get_log_destination` / `create_log_destination` / `update_log_destination` / `delete_log_destination` | Log delivery destinations. Credentials are write-only: required on create, omit them on update to keep the stored value |
| `list_edge_compute_functions` / `get_edge_compute_function` / `create_edge_compute_function` / `update_edge_compute_function` / `delete_edge_compute_function` | Edge-compute functions (`name`, `routes`, viewer/origin request/response code). Enabling edge compute for the service is not managed here |

Log destinations and edge-compute functions are UUID-keyed like the other lists: `create_*` returns the new item with its UUID and `update_*` replaces the whole item while keeping its UUID. `delete_log_destination` is refused, with the users listed, while a behavior's `logs_streaming` or the WAF security log shipping still uses it. `get_service_config_schema` also serves `log_destination`, `edge_compute_function`, `protocol` and `geo_restriction`.

### Traffic Policies

| Tool                    | Description                       |
| ----------------------- | --------------------------------- |
| `list_traffic_policies` | List CDN traffic routing policies |
| `get_traffic_policy`    | Get a specific traffic policy     |
| `create_traffic_policy` | Create a traffic routing policy   |
| `update_traffic_policy` | Update a traffic routing policy   |
| `delete_traffic_policy` | Delete a traffic policy           |

### Account Providers

| Tool                      | Description                                |
| ------------------------- | ------------------------------------------ |
| `list_account_providers`  | List all CDN providers in the account      |
| `get_account_provider`    | Get details of a specific account provider |
| `create_account_provider` | Add a CDN provider to the account          |
| `update_account_provider` | Update an account provider                 |
| `delete_account_provider` | Remove a CDN provider from the account     |

### Certificates

| Tool                 | Description                 |
| -------------------- | --------------------------- |
| `list_certificates`  | List SSL/TLS certificates   |
| `get_certificate`    | Get a specific certificate  |
| `create_certificate` | Create/upload a certificate |
| `update_certificate` | Update a certificate        |
| `delete_certificate` | Delete a certificate        |

### Monitors (Health & Performance)

| Tool                       | Description                        |
| -------------------------- | ---------------------------------- |
| `list_health_checks`       | List health checks for a service   |
| `get_health_check`         | Get a specific health check        |
| `create_health_check`      | Create a health check              |
| `update_health_check`      | Update a health check              |
| `delete_health_check`      | Delete a health check              |
| `list_performance_checks`  | List performance monitoring checks |
| `get_performance_check`    | Get a specific performance check   |
| `create_performance_check` | Create a performance check         |
| `update_performance_check` | Update a performance check         |
| `delete_performance_check` | Delete a performance check         |

### Cache Purge

| Tool                | Description                            |
| ------------------- | -------------------------------------- |
| `purge_cache`       | Purge cached content by URL            |
| `purge_cache_tags`  | Purge cached content by cache tags     |
| `purge_all`         | Purge all cached content for a service |
| `get_purge_history` | Get purge operation history            |

### Alerts

| Tool                  | Description                              |
| --------------------- | ---------------------------------------- |
| `list_alerts`         | List all configured alerts               |
| `list_alert_channels` | List alert notification channels         |
| `test_alert`          | Trigger a test notification for an alert |

### Traffic Analytics

| Tool                                 | Description                                                              |
| ------------------------------------ | ------------------------------------------------------------------------ |
| `get_traffic_analytics_overtime`     | Get traffic metrics (requests/bytes) over time, minute/hour/day buckets  |
| `get_traffic_analytics_top_stats`    | Get the top 5 values of every dimension (country, provider, path, etc.)  |
| `get_traffic_analytics_sampled_logs` | Get up to 100 sampled CDN traffic log entries, newest first              |
| `get_traffic_top_values`             | Get the top N (1-100) values of one dimension, e.g. the 50 top paths     |
| `get_traffic_by_country`             | Get traffic by country, split per CDN provider                           |
| `get_traffic_stats`                  | Get basic traffic statistics for a service                               |

The analytics tools take filters as `{field, operator, value}` objects. The fields and the operators each supports match traffic-reporting-service (for example `client_ip`, `operating_system`, `response_source`, `subdivision` and the CMCD streaming-quality fields); an invalid filter is rejected with a message listing the valid options before any request is made. `start` must be within the last 31 days and `end` defaults to now. Over-time queries are limited to 2000 points. Top stats and sampled logs ignore `granularity` (and sampled logs ignore `measure_type`); those arguments are kept for compatibility.

### Security Analytics (WAF)

| Tool                             | Description                                              |
| -------------------------------- | -------------------------------------------------------- |
| `get_security_requests_overtime` | Get WAF blocked/allowed request counts over time         |
| `get_security_top_stats`         | Get top WAF request attributes (country, IP, path, etc.) |
| `get_security_sampled_logs`      | Get sampled raw WAF log entries                          |

### Events

| Tool                             | Description                               |
| -------------------------------- | ----------------------------------------- |
| `get_traffic_events_for_service` | Get traffic events for a specific service |
| `get_traffic_events_for_account` | Get traffic events across the account     |

## Using the IO River MCP Server

The server is publicly available at **https://mcp.ioriver.io/mcp**.

You need an IO River API token to authenticate. Your token is passed as a Bearer header and forwarded directly to the IO River API — the server never stores it.

### Claude Desktop

Add the following to your `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "ioriver": {
      "command": "npx",
      "args": ["mcp-remote", "https://mcp.ioriver.io/mcp", "--header", "Authorization: Bearer YOUR_IORIVER_API_TOKEN"]
    }
  }
}
```

Config file location:

- **macOS**: `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Windows**: `%APPDATA%\Claude\claude_desktop_config.json`

### Cursor / VS Code (GitHub Copilot)

Add to your MCP settings:

```json
{
  "servers": {
    "ioriver": {
      "url": "https://mcp.ioriver.io/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_IORIVER_API_TOKEN"
      }
    }
  }
}
```

### Direct HTTP (for testing)

```bash
curl -X POST https://mcp.ioriver.io/mcp \
  -H "Authorization: Bearer YOUR_IORIVER_API_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","method":"tools/list","id":1}'
```

## Local Development

```bash
pipenv install
pipenv run python src/main.py
```

Server starts on http://localhost:3000. Use the same `curl` command above substituting `http://localhost:3000/mcp`.

## Example Prompts

- _"List all my IO River services"_
- _"Show traffic policies for service abc123"_
- _"Purge the cache for /images/\* on service abc123"_
- _"Show traffic stats for the last 24 hours on service abc123"_
- _"Which countries had the most traffic in the last day?"_
- _"What traffic was blocked by security in the last 24 hours?"_
- _"Show me the top security threats on service abc123 today"_
- _"Create a behavior to cache /static/\* for 5 minutes, then deploy it"_
- _"Add a Fastly provider to my service abc123 and route 50% of the traffic to it"_
- _"Are there any active alerts?"_
