# Customer adapter extension point

This directory is reserved for reviewed, provider-neutral customer adapter modules loaded through DII's trusted operator module loader.

Customer integrations must implement the documented DII provider contracts and pass the corresponding conformance suites. Do not add customer-branded adapters, credentials, tenant defaults, database names, schema assumptions, or deployment configuration here. TradeMate and every other customer use the same documented onboarding boundary after launch.

The built-in database-free runtime and built-in generic providers remain in `src/`; this directory is only for explicitly configured external modules. No module in this directory is loaded unless an operator supplies its reviewed absolute path.
