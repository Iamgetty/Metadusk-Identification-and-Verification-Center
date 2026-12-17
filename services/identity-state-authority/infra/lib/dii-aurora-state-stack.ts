import * as cdk from "aws-cdk-lib";
import { Duration, RemovalPolicy, Stack, StackProps } from "aws-cdk-lib";
import * as apigateway from "aws-cdk-lib/aws-apigateway";
import * as cr from "aws-cdk-lib/custom-resources";
import * as ec2 from "aws-cdk-lib/aws-ec2";
import * as iam from "aws-cdk-lib/aws-iam";
import * as lambda from "aws-cdk-lib/aws-lambda";
import * as nodejs from "aws-cdk-lib/aws-lambda-nodejs";
import * as logs from "aws-cdk-lib/aws-logs";
import * as rds from "aws-cdk-lib/aws-rds";
import * as secretsmanager from "aws-cdk-lib/aws-secretsmanager";
import { Construct } from "constructs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

export class DiiAuroraIdentityStateStack extends Stack {
  constructor(scope: Construct, id: string, props?: StackProps) {
    super(scope, id, props);

    if (this.region !== "eu-north-1") {
      throw new Error("DII identity state authority is pinned to eu-north-1.");
    }

    const vpc = ec2.Vpc.fromVpcAttributes(this, "ExistingDiiVpc", {
      vpcId: "vpc-0f70c1ea3d369e288",
      vpcCidrBlock: "10.82.0.0/16",
      availabilityZones: ["eu-north-1a", "eu-north-1b"],
      privateSubnetIds: [
        "subnet-07c038b441fa7ae4b",
        "subnet-01156d5ea16f4b43c"
      ]
    });
    const privateSubnets = [
      ec2.Subnet.fromSubnetId(this, "DiiPrivateSubnetA", "subnet-07c038b441fa7ae4b"),
      ec2.Subnet.fromSubnetId(this, "DiiPrivateSubnetB", "subnet-01156d5ea16f4b43c")
    ];

    // Existing endpoint security group already accepts HTTPS only from the
    // DII production egress security group. Existing DII host rules are reused.
    const endpointSecurityGroup = ec2.SecurityGroup.fromSecurityGroupId(
      this,
      "ExistingDiiVpcEndpointSecurityGroup",
      "sg-0a41562aa777c85b6",
      { mutable: false }
    );
    const executeApiEndpoint = vpc.addInterfaceEndpoint("DiiStateExecuteApiEndpoint", {
      service: new ec2.InterfaceVpcEndpointService(
        "com.amazonaws.eu-north-1.execute-api",
        443
      ),
      subnets: { subnets: privateSubnets },
      securityGroups: [endpointSecurityGroup],
      privateDnsEnabled: false
    });

    const clusterSecurityGroup = new ec2.SecurityGroup(this, "AuroraSecurityGroup", {
      vpc,
      description: "No direct client ingress; DII state access is through RDS Data API only.",
      allowAllOutbound: false
    });

    const cluster = new rds.DatabaseCluster(this, "DiiIdentityStateAurora", {
      engine: rds.DatabaseClusterEngine.auroraPostgres({
        version: rds.AuroraPostgresEngineVersion.of("16.16", "16")
      }),
      credentials: rds.Credentials.fromGeneratedSecret("dii_state_admin"),
      defaultDatabaseName: "dii_identity_state",
      writer: rds.ClusterInstance.serverlessV2("writer", { availabilityZone: "eu-north-1a" }),
      readers: [
        rds.ClusterInstance.serverlessV2("reader", { availabilityZone: "eu-north-1b", scaleWithWriter: true })
      ],
      serverlessV2MinCapacity: 0.5,
      serverlessV2MaxCapacity: 4,
      vpc,
      vpcSubnets: { subnets: privateSubnets },
      securityGroups: [clusterSecurityGroup],
      storageEncrypted: true,
      backup: { retention: Duration.days(35) },
      deletionProtection: true,
      removalPolicy: RemovalPolicy.RETAIN,
      cloudwatchLogsExports: ["postgresql"],
      cloudwatchLogsRetention: logs.RetentionDays.ONE_MONTH,
      copyTagsToSnapshot: true
    });
    const cfnCluster = cluster.node.defaultChild as rds.CfnDBCluster;
    cfnCluster.enableHttpEndpoint = true;

    const runtimeSecret = new secretsmanager.Secret(this, "DiiStateRuntimeDatabaseSecret", {
      secretName: "metadusk/dii/state-authority/runtime-db",
      description: "Least-privilege database user for the DII identity-state Lambda. Not available to DII Identity Core.",
      removalPolicy: RemovalPolicy.RETAIN,
      generateSecretString: {
        secretStringTemplate: JSON.stringify({ username: "dii_state_runtime" }),
        generateStringKey: "password",
        passwordLength: 48,
        excludePunctuation: true
      }
    });

    const serviceRoot = fileURLToPath(new URL("../../", import.meta.url));
    const stateHandlerLogGroup = new logs.LogGroup(this, "DiiStateApiLambdaLogs", {
      logGroupName: "/aws/lambda/metadusk-dii-state-api",
      retention: logs.RetentionDays.ONE_MONTH,
      removalPolicy: RemovalPolicy.RETAIN
    });
    const stateHandler = new nodejs.NodejsFunction(this, "DiiStateApiHandler", {
      functionName: "metadusk-dii-state-api",
      entry: path.join(serviceRoot, "src", "handler.mjs"),
      handler: "handler",
      runtime: lambda.Runtime.NODEJS_22_X,
      memorySize: 512,
      timeout: Duration.seconds(20),
      reservedConcurrentExecutions: 10,
      environment: {
        DII_STATE_CLUSTER_ARN: cluster.clusterArn,
        DII_STATE_RUNTIME_SECRET_ARN: runtimeSecret.secretArn,
        DII_STATE_DATABASE: "dii_identity_state"
      },
      bundling: {
        minify: true,
        sourceMap: true,
        target: "node22"
      },
      logGroup: stateHandlerLogGroup,
      description: "Tenant-scoped DII identity state API; no direct database sockets."
    });
    runtimeSecret.grantRead(stateHandler);
    stateHandler.addToRolePolicy(new iam.PolicyStatement({
      actions: [
        "rds-data:BeginTransaction",
        "rds-data:ExecuteStatement",
        "rds-data:CommitTransaction",
        "rds-data:RollbackTransaction"
      ],
      resources: [cluster.clusterArn]
    }));

    const migrationHandlerLogGroup = new logs.LogGroup(this, "DiiStateMigrationLambdaLogs", {
      logGroupName: "/aws/lambda/metadusk-dii-state-migration",
      retention: logs.RetentionDays.ONE_MONTH,
      removalPolicy: RemovalPolicy.RETAIN
    });
    const migrationHandler = new nodejs.NodejsFunction(this, "DiiStateMigrationHandler", {
      functionName: "metadusk-dii-state-migration",
      entry: path.join(serviceRoot, "src", "migrate.mjs"),
      handler: "handler",
      runtime: lambda.Runtime.NODEJS_22_X,
      memorySize: 512,
      timeout: Duration.minutes(14),
      reservedConcurrentExecutions: 1,
      environment: {},
      bundling: {
        minify: true,
        sourceMap: true,
        target: "node22"
      },
      logGroup: migrationHandlerLogGroup,
      description: "Controlled schema migration handler; master secret is not exposed to the state API."
    });
    if (!cluster.secret) throw new Error("Aurora master secret was not generated.");
    cluster.secret.grantRead(migrationHandler);
    runtimeSecret.grantRead(migrationHandler);
    migrationHandler.addToRolePolicy(new iam.PolicyStatement({
      actions: [
        "rds-data:BeginTransaction",
        "rds-data:ExecuteStatement",
        "rds-data:CommitTransaction",
        "rds-data:RollbackTransaction"
      ],
      resources: [cluster.clusterArn]
    }));

    const migrationProvider = new cr.Provider(this, "DiiStateMigrationProvider", {
      onEventHandler: migrationHandler
    });
    const schemaMigration = new cdk.CustomResource(this, "DiiStateSchemaMigration", {
      serviceToken: migrationProvider.serviceToken,
      properties: {
        ClusterArn: cluster.clusterArn,
        MasterSecretArn: cluster.secret.secretArn,
        RuntimeSecretArn: runtimeSecret.secretArn,
        Database: "dii_identity_state",
        SchemaRevision: "0001"
      }
    });
    stateHandler.node.addDependency(schemaMigration);

    const accessLogs = new logs.LogGroup(this, "DiiStateApiAccessLogs", {
      retention: logs.RetentionDays.ONE_MONTH,
      removalPolicy: RemovalPolicy.RETAIN
    });
    const diiRuntimeRole = iam.Role.fromRoleName(
      this,
      "ExistingDiiProductionRuntimeRole",
      "MetaduskDIIProductionRuntimeRole",
      { mutable: true }
    );
    const apiPolicy = new iam.PolicyDocument({
      statements: [
        new iam.PolicyStatement({
          effect: iam.Effect.DENY,
          principals: [new iam.AnyPrincipal()],
          actions: ["execute-api:Invoke"],
          resources: ["execute-api:/*"],
          conditions: {
            StringNotEquals: { "aws:SourceVpc": "vpc-0f70c1ea3d369e288" }
          }
        }),
        new iam.PolicyStatement({
          principals: [new iam.ArnPrincipal(diiRuntimeRole.roleArn)],
          actions: ["execute-api:Invoke"],
          resources: ["execute-api:/*"]
        })
      ]
    });
    const api = new apigateway.RestApi(this, "DiiPrivateIdentityStateApi", {
      restApiName: "metadusk-dii-identity-state",
      description: "Private IAM-authenticated state API for standalone first-party DII.",
      endpointConfiguration: {
        types: [apigateway.EndpointType.PRIVATE]
      },
      policy: apiPolicy,
      deployOptions: {
        stageName: "prod",
        accessLogDestination: new apigateway.LogGroupLogDestination(accessLogs),
        accessLogFormat: apigateway.AccessLogFormat.jsonWithStandardFields({
          caller: true,
          httpMethod: true,
          ip: false,
          protocol: false,
          requestTime: true,
          resourcePath: true,
          responseLength: true,
          status: true,
          user: false
        }),
        metricsEnabled: true,
        loggingLevel: apigateway.MethodLoggingLevel.ERROR,
        dataTraceEnabled: false
      }
    });
    const cfnExecuteApiEndpoint = executeApiEndpoint.node.defaultChild as ec2.CfnVPCEndpoint;
    cfnExecuteApiEndpoint.policyDocument = new iam.PolicyDocument({
      statements: [
        new iam.PolicyStatement({
          principals: [new iam.AnyPrincipal()],
          actions: ["execute-api:Invoke"],
          resources: [api.arnForExecuteApi("*", "/*")]
        })
      ]
    }).toJSON();

    const stateResource = api.root.addResource("v1").addResource("identity-state");
    stateResource.addMethod("POST", new apigateway.LambdaIntegration(stateHandler), {
      authorizationType: apigateway.AuthorizationType.IAM
    });
    api.node.addDependency(schemaMigration);
    api.deploymentStage.node.addDependency(schemaMigration);

    diiRuntimeRole.addToPrincipalPolicy(new iam.PolicyStatement({
      actions: ["execute-api:Invoke"],
      resources: [api.arnForExecuteApi("POST", "/v1/identity-state")]
    }));

    new cdk.CfnOutput(this, "DiiStateApiUrl", {
      value: "https://" + cdk.Fn.select(0, executeApiEndpoint.vpcEndpointDnsEntries) + "/prod/v1/identity-state",
      description: "VPC-endpoint-specific private API URL. Requests must include the signed x-apigw-api-id header."
    });
    new cdk.CfnOutput(this, "DiiStateApiId", {
      value: api.restApiId,
      description: "Value for the signed x-apigw-api-id request header."
    });
    new cdk.CfnOutput(this, "DiiStateAuroraClusterArn", {
      value: cluster.clusterArn
    });
    new cdk.CfnOutput(this, "DiiStateRuntimeSecretArn", {
      value: runtimeSecret.secretArn
    });
    new cdk.CfnOutput(this, "DiiStateExecuteApiVpcEndpointId", {
      value: executeApiEndpoint.vpcEndpointId
    });
  }
}
