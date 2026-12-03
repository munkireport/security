<?php
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Capsule\Manager as Capsule;

class SecurityAddEdrAndWidenFilevaultUsers extends Migration
{
    private $tableName = 'security';

    public function up()
    {
        $capsule = new Capsule();
        $capsule::schema()->table($this->tableName, function (Blueprint $table) {
            $table->boolean('edr_present')->nullable();
            $table->string('edr_vendor')->nullable();
            $table->boolean('edr_active')->nullable();
            $table->index('edr_present');
            $table->index('edr_vendor');
            $table->index('edr_active');
            $table->text('filevault_users')->nullable()->change();
        });
    }

    public function down()
    {
        $capsule = new Capsule();
        $capsule::schema()->table($this->tableName, function (Blueprint $table) {
            $table->dropColumn(['edr_present', 'edr_vendor', 'edr_active']);
            $table->string('filevault_users')->nullable()->change();
        });
    }
}
