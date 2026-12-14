package com.example.data.local.db

import android.content.Context
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase
import kotlinx.coroutines.flow.Flow

@Entity(tableName = "scan_history")
data class ScanHistoryEntity(
  @PrimaryKey val scanId: String,
  val startedAtEpochMs: Long,
  val finishedAtEpochMs: Long,
  val modeName: String,
  val backendName: String,
  val overallRiskScore: Int,
  val overallSeverityName: String,
  val totalPackages: Int,
  val activeFindingsCount: Int,
  val reportJson: String
)

@Entity(tableName = "ioc_indicators")
data class IocIndicatorEntity(
  @PrimaryKey val id: String,
  val typeName: String,
  val value: String,
  val family: String,
  val severityName: String,
  val source: String,
  val description: String,
  val isBundled: Boolean
)

@Entity(tableName = "allowlist_rules")
data class AllowlistEntity(
  @PrimaryKey val id: String,
  val packageName: String,
  val apkSha256: String?,
  val ruleId: String?,
  val reason: String,
  val createdAtEpochMs: Long
)

@Entity(tableName = "vt_cache")
data class VtCacheEntity(
  @PrimaryKey val sha256: String,
  val verdictName: String,
  val maliciousCount: Int,
  val suspiciousCount: Int,
  val harmlessCount: Int,
  val undetectedCount: Int,
  val permalink: String,
  val queriedAtEpochMs: Long,
  val expiresAtEpochMs: Long,
  val note: String?
)

@Dao
interface ScanHistoryDao {
  @Query("SELECT * FROM scan_history ORDER BY startedAtEpochMs DESC LIMIT 30")
  fun observeHistory(): Flow<List<ScanHistoryEntity>>

  @Query("SELECT * FROM scan_history ORDER BY startedAtEpochMs DESC LIMIT 1")
  suspend fun getLatest(): ScanHistoryEntity?

  @Insert(onConflict = OnConflictStrategy.REPLACE)
  suspend fun insert(entity: ScanHistoryEntity)

  @Query("DELETE FROM scan_history WHERE scanId = :scanId")
  suspend fun deleteById(scanId: String)
}

@Dao
interface IocDao {
  @Query("SELECT * FROM ioc_indicators ORDER BY isBundled ASC, family ASC")
  fun observeAll(): Flow<List<IocIndicatorEntity>>

  @Query("SELECT * FROM ioc_indicators")
  suspend fun getAllOnce(): List<IocIndicatorEntity>

  @Insert(onConflict = OnConflictStrategy.REPLACE)
  suspend fun insertAll(items: List<IocIndicatorEntity>)

  @Query("DELETE FROM ioc_indicators WHERE isBundled = 0")
  suspend fun clearCustomIndicators()
}

@Dao
interface AllowlistDao {
  @Query("SELECT * FROM allowlist_rules ORDER BY createdAtEpochMs DESC")
  fun observeAll(): Flow<List<AllowlistEntity>>

  @Query("SELECT * FROM allowlist_rules")
  suspend fun getAllOnce(): List<AllowlistEntity>

  @Insert(onConflict = OnConflictStrategy.REPLACE)
  suspend fun insert(rule: AllowlistEntity)

  @Query("DELETE FROM allowlist_rules WHERE id = :id")
  suspend fun deleteById(id: String)
}

@Dao
interface VtCacheDao {
  @Query("SELECT * FROM vt_cache WHERE sha256 = :sha256 LIMIT 1")
  suspend fun getByHash(sha256: String): VtCacheEntity?

  @Query("SELECT COUNT(*) FROM vt_cache WHERE expiresAtEpochMs > :nowEpochMs")
  fun observeValidCount(nowEpochMs: Long): Flow<Int>

  @Insert(onConflict = OnConflictStrategy.REPLACE)
  suspend fun upsert(entry: VtCacheEntity)

  @Query("DELETE FROM vt_cache WHERE expiresAtEpochMs <= :nowEpochMs")
  suspend fun purgeExpired(nowEpochMs: Long)

  @Query("DELETE FROM vt_cache")
  suspend fun clearAll()
}

@Database(
  entities = [
    ScanHistoryEntity::class,
    IocIndicatorEntity::class,
    AllowlistEntity::class,
    VtCacheEntity::class
  ],
  version = 2,
  exportSchema = false
)
abstract class SentinelDatabase : RoomDatabase() {
  abstract fun scanHistoryDao(): ScanHistoryDao
  abstract fun iocDao(): IocDao
  abstract fun allowlistDao(): AllowlistDao
  abstract fun vtCacheDao(): VtCacheDao

  companion object {
    @Volatile
    private var INSTANCE: SentinelDatabase? = null

    val MIGRATION_1_2 = object : Migration(1, 2) {
      override fun migrate(db: SupportSQLiteDatabase) {
        db.execSQL(
          """
          CREATE TABLE IF NOT EXISTS `vt_cache` (
            `sha256` TEXT NOT NULL,
            `verdictName` TEXT NOT NULL,
            `maliciousCount` INTEGER NOT NULL,
            `suspiciousCount` INTEGER NOT NULL,
            `harmlessCount` INTEGER NOT NULL,
            `undetectedCount` INTEGER NOT NULL,
            `permalink` TEXT NOT NULL,
            `queriedAtEpochMs` INTEGER NOT NULL,
            `expiresAtEpochMs` INTEGER NOT NULL,
            `note` TEXT,
            PRIMARY KEY(`sha256`)
          )
          """.trimIndent()
        )
      }
    }

    fun getInstance(context: Context): SentinelDatabase {
      return INSTANCE ?: synchronized(this) {
        INSTANCE ?: Room.databaseBuilder(
          context.applicationContext,
          SentinelDatabase::class.java,
          "sentinel_audit.db"
        )
          .addMigrations(MIGRATION_1_2)
          .build()
          .also { INSTANCE = it }
      }
    }
  }
}
