# app_devices_url Schema

```txt
http://schema.nethserver.org/idp/register-client-input.json#/properties/app_devices_url
```

Opt-in device bridge at /identity/ns8/devices on an exact HTTPS callback origin. null removes it; omission preserves it. Credentials are derived server-side, never supplied by a browser.

| Abstract            | Extensible | Status         | Identifiable            | Custom Properties | Additional Properties | Access Restrictions | Defined In                                                                            |
| :------------------ | :--------- | :------------- | :---------------------- | :---------------- | :-------------------- | :------------------ | :------------------------------------------------------------------------------------ |
| Can be instantiated | No         | Unknown status | Unknown identifiability | Forbidden         | Allowed               | none                | [register-client-input.json\*](idp/register-client-input.json "open original schema") |

## app_devices_url Type

`string`

## app_devices_url Constraints

**maximum length**: the maximum number of characters for this string is: `2048`

**minimum length**: the minimum number of characters for this string is: `1`
