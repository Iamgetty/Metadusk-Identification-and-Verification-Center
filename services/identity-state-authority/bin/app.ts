import * as cdk from "aws-cdk-lib";
import { DiiAuroraIdentityStateStack } from "../infra/lib/dii-aurora-state-stack.js";

const app = new cdk.App();
new DiiAuroraIdentityStateStack(app, "MetaduskDiiIdentityStateAuthority", {
  env: {
    account: process.env.CDK_DEFAULT_ACCOUNT ?? "661406600284",
    region: "eu-north-1"
  },
  description: "Separately operated Aurora PostgreSQL identity-state authority for standalone first-party DII."
});
