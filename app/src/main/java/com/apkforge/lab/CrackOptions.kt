package com.apkforge.lab

import java.io.Serializable

data class CrackOptions(
    val patchGetKey: Boolean = true,
    val patchLicense: Boolean = true,
    val patchBilling: Boolean = true,
    val patchSignature: Boolean = true,
    val debuggable: Boolean = true,
    val resign: Boolean = true
) : Serializable
