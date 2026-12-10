package com.prywarp.android

import android.app.Application
import com.prywarp.android.data.PryWarpRepository

class PryWarpApp : Application() {

    lateinit var repository: PryWarpRepository
        private set

    override fun onCreate() {
        super.onCreate()
        instance = this
        repository = PryWarpRepository(this)
    }

    companion object {
        @Volatile
        lateinit var instance: PryWarpApp
            private set
    }
}
