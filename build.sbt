ThisBuild / scalaVersion := "2.13.14"
ThisBuild / version := "1.0.0"
ThisBuild / organization := "tcgw"

// -unchecked 必须保留:遗留代码里被擦除的类型模式只有打开它才会报警,
// 这些警告本身就是漏洞报告的一部分。
ThisBuild / scalacOptions ++= Seq(
  "-deprecation",
  "-feature",
  "-unchecked",
  "-encoding", "utf-8"
)

lazy val root = (project in file("."))
  .settings(
    name := "tc-gateway",
    libraryDependencies += "org.scalatest" %% "scalatest" % "3.2.19" % Test
  )
